package users

import (
	"net/http"
	"testing"
)

// TestDemotedRootInFlightRequestCanRestoreRoot is a FINDING test (High).
// The transactional re-check builds authority from the Actor.Role string that
// was resolved before the request waited on the role-tree lock. It never
// reconciles that snapshot with the caller's current user row: even when the
// target is the caller (so the row is locked and now role=viewer), authority
// is evaluated from Actor.Role=admin. A root user who is demoted by another
// root can therefore have an in-flight request re-promote itself after the
// demotion commits, defeating revocation.
func TestDemotedRootInFlightRequestCanRestoreRoot(t *testing.T) {
	fx := openRBACFixture(t)
	ctx := t.Context()
	root2 := mustCreateUser(t, fx.env.store, CreateUserParams{
		Email: "root2@example.test", PasswordHash: mustHashPassword(t, "root2-secret"), Role: "admin",
	})
	root2Token := fx.loginToken(t, root2.Email, "root2-secret")

	release := holdRoleTreeLock(t, fx.env.pool)

	// Root 1 revokes root 2's root role. Its store transaction waits first.
	demoteCh := attackGoRequest(ctx, http.MethodPatch, fx.server.URL+"/api/users/"+root2.ID, fx.adminToken,
		mustJSON(t, UpdateUserRequest{Role: attackPtr("viewer")}))
	waitForAdvisoryWaiters(t, fx.env.pool, 1)

	// Root 2 resolved as an active admin while the demotion was uncommitted and
	// now queues a self re-promotion behind it on the role-tree lock.
	repromoteCh := attackGoRequest(ctx, http.MethodPatch, fx.server.URL+"/api/users/"+root2.ID, root2Token,
		mustJSON(t, UpdateUserRequest{Role: attackPtr("admin")}))
	waitForAdvisoryWaiters(t, fx.env.pool, 2)

	release()
	demoteRes := awaitAttackResult(t, demoteCh, "root demotion")
	repromoteRes := awaitAttackResult(t, repromoteCh, "stale root self-repromotion")

	if demoteRes.status != http.StatusOK {
		t.Fatalf("root demotion status = %d, want 200: %s", demoteRes.status, demoteRes.body)
	}
	if repromoteRes.status != http.StatusForbidden {
		t.Errorf("FINDING (High): demoted root's queued PATCH status = %d, want 403: %s", repromoteRes.status, repromoteRes.body)
	}
	after := storedUser(t, fx.env.store, root2.ID)
	if after.Role != "viewer" {
		t.Errorf("FINDING (High): demotion was overwritten: root2 role = %q, want viewer (stale PATCH status %d)", after.Role, repromoteRes.status)
	}
	if after.Role == "admin" {
		// Demonstrate the stale request leaves a usable root credential.
		again := fx.loginToken(t, root2.Email, "root2-secret")
		if got := fx.request(t, http.MethodPut, "/api/roles/admin", again, `{"admin":"","capabilities":["*"]}`).Status; got != http.StatusOK {
			t.Errorf("post-revocation root login PUT /api/roles/admin status = %d, want 200", got)
		}
	}
}
