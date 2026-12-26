package users

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
)

// attackGoResult is the outcome of an HTTP request issued off the test
// goroutine (t.Fatalf must not be called from another goroutine).
type attackGoResult struct {
	status int
	body   string
	err    error
}

func attackGoRequest(ctx context.Context, method, url, token, body string) <-chan attackGoResult {
	ch := make(chan attackGoResult, 1)
	go func() {
		var reader io.Reader
		if body != "" {
			reader = strings.NewReader(body)
		}
		req, err := http.NewRequestWithContext(ctx, method, url, reader)
		if err != nil {
			ch <- attackGoResult{err: err}
			return
		}
		if body != "" {
			req.Header.Set("Content-Type", "application/json")
		}
		if token != "" {
			req.Header.Set("Authorization", "Bearer "+token)
		}
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			ch <- attackGoResult{err: err}
			return
		}
		raw, readErr := io.ReadAll(resp.Body)
		closeErr := resp.Body.Close()
		ch <- attackGoResult{status: resp.StatusCode, body: string(raw), err: errors.Join(readErr, closeErr)}
	}()
	return ch
}

func awaitAttackResult(t *testing.T, ch <-chan attackGoResult, label string) attackGoResult {
	t.Helper()
	select {
	case res := <-ch:
		if res.err != nil {
			t.Fatalf("%s: request error: %v", label, res.err)
		}
		return res
	case <-time.After(15 * time.Second):
		t.Fatalf("%s: timed out waiting for response (request is blocked on a lock)", label)
		return attackGoResult{}
	}
}

// holdRoleTreeLock takes the same advisory lock Store mutations serialize on,
// so a handler request can be paused after its authorization read and before
// its write commits. The returned release func rolls the holder transaction
// back and is also registered as cleanup.
func holdRoleTreeLock(t *testing.T, pool *pgxpool.Pool) func() {
	t.Helper()
	ctx := t.Context()
	tx, err := pool.Begin(ctx)
	if err != nil {
		t.Fatalf("begin role-tree lock tx: %v", err)
	}
	if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtextextended('trust_role_tree', 0))`); err != nil {
		_ = tx.Rollback(context.WithoutCancel(ctx))
		t.Fatalf("acquire role-tree advisory lock: %v", err)
	}
	released := false
	release := func() {
		if released {
			return
		}
		released = true
		if err := tx.Rollback(context.WithoutCancel(ctx)); err != nil {
			t.Errorf("release role-tree advisory lock: %v", err)
		}
	}
	t.Cleanup(release)
	return release
}

// waitForAdvisoryWaiters blocks until at least want transactions are queued on
// an advisory lock, proving the in-flight handler requests passed authorization
// and are paused at their role-tree lock.
func waitForAdvisoryWaiters(t *testing.T, pool *pgxpool.Pool, want int) {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for {
		var waiting int
		if err := pool.QueryRow(t.Context(),
			`SELECT count(*) FROM pg_locks WHERE locktype = 'advisory' AND NOT granted`).Scan(&waiting); err != nil {
			t.Fatalf("count advisory-lock waiters: %v", err)
		}
		if waiting >= want {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for %d advisory-lock waiters, saw %d", want, waiting)
		}
		time.Sleep(2 * time.Millisecond)
	}
}

// TestStaleUserAuthorizationAllowsPromotedAdminTakeover is a FINDING test
// (Critical). applyUserPatch authorizes against a GetUser snapshot read outside
// the write transaction (rbac_handlers.go), and UpdateUserPassword takes no
// role-tree lock and never re-checks CanManage (store.go). If a root promotes
// a managed user to the root role while the manager has an in-flight password
// reset for that user, the reset commits, the promotion then commits, and the
// manager can log in as the new root admin with the password it chose.
//
// The advisory lock only widens a real race: the window is the bcrypt hash in
// patchPassword, which runs after the stale authorization read.
func TestStaleUserAuthorizationAllowsPromotedAdminTakeover(t *testing.T) {
	fx := openDelegationAttackFixture(t)
	ctx := t.Context()
	const takeoverPassword = "team-lead-takeover-password"

	release := holdRoleTreeLock(t, fx.env.pool)

	// 1. Root promotes the managed viewer account to the root role. Its
	// authorization read succeeds, then UpdateUserRole waits on the role lock.
	promoteCh := attackGoRequest(ctx, http.MethodPatch, fx.server.URL+"/api/users/"+fx.viewer.ID, fx.adminToken,
		mustJSON(t, UpdateUserRequest{Role: attackPtr("admin")}))
	waitForAdvisoryWaiters(t, fx.env.pool, 1)

	// 2. While the promotion is uncommitted, team-lead resets the same user's
	// password. GetUser still reports role=viewer, so requireManage passes;
	// UpdateUserPassword only locks the user row and commits immediately.
	leadCh := attackGoRequest(ctx, http.MethodPatch, fx.server.URL+"/api/users/"+fx.viewer.ID, fx.leadToken,
		mustJSON(t, UpdateUserRequest{Password: attackPtr(takeoverPassword)}))
	leadRes := awaitAttackResult(t, leadCh, "team-lead stale-authorized password reset")

	release()
	promoteRes := awaitAttackResult(t, promoteCh, "root promotion")
	if promoteRes.status != http.StatusOK {
		t.Fatalf("root promotion PATCH status = %d, want 200: %s", promoteRes.status, promoteRes.body)
	}
	promoted := storedUser(t, fx.env.store, fx.viewer.ID)
	if promoted.Role != "admin" || promoted.Status != string(StatusActive) {
		t.Fatalf("promoted user = role %q status %q, want active admin", promoted.Role, promoted.Status)
	}
	if leadRes.status != http.StatusForbidden {
		t.Errorf("FINDING (Critical): stale-authorized password reset status = %d, want 403: %s", leadRes.status, leadRes.body)
	}

	// 3. The attacker knows the promoted root account's password.
	loginRes := doAuthRequest(t, http.MethodPost, fx.server.URL+"/api/auth/login", "",
		mustJSON(t, LoginRequest{Email: fx.viewer.Email, Password: takeoverPassword}))
	if loginRes.Status == http.StatusOK {
		var payload LoginResponse
		if err := json.Unmarshal(loginRes.Body, &payload); err != nil {
			t.Fatalf("decode takeover login: %v", err)
		}
		rootToken := payload.Token
		// Prove root authority, not just authentication: edit the root role and
		// the team-lead's own display name through root-only management.
		if got := fx.request(t, http.MethodPut, "/api/roles/admin", rootToken, `{"admin":"","capabilities":["*"]}`).Status; got != http.StatusOK {
			t.Errorf("takeover token PUT /api/roles/admin status = %d, want 200", got)
		}
		if got := fx.request(t, http.MethodPatch, "/api/users/"+fx.lead.ID, rootToken,
			`{"displayName":"Owned By Team Lead"}`).Status; got != http.StatusOK {
			t.Errorf("takeover token PATCH team-lead displayName status = %d, want 200", got)
		}
		t.Errorf("FINDING (Critical): team-lead reset the password of %s while it was being promoted to root, then logged in as root admin", fx.viewer.Email)
		return
	}
	if loginRes.Status != http.StatusUnauthorized {
		t.Errorf("takeover login status = %d, want 200 (takeover) or 401 (fixed): %s", loginRes.Status, loginRes.Body)
	}
}

// TestConcurrentRoleReparentRevocationCanBeOverwritten is a FINDING test
// (High). authorizeRoleUpsert reads the current role row and the live tree
// outside Store.UpsertRole's role-tree transaction. When an admin re-parents
// viewer away from team-lead, an in-flight team-lead PUT that authorized
// against the old parent is still accepted and re-parents viewer back under
// team-lead. Both requests return 200 and the admin's revocation is lost.
func TestConcurrentRoleReparentRevocationCanBeOverwritten(t *testing.T) {
	fx := openDelegationAttackFixture(t)
	ctx := t.Context()
	release := holdRoleTreeLock(t, fx.env.pool)

	// Admin's reparent of viewer back to admin queues first on the role lock.
	adminCh := attackGoRequest(ctx, http.MethodPut, fx.server.URL+"/api/roles/viewer", fx.adminToken,
		`{"admin":"admin","capabilities":["series:read"]}`)
	waitForAdvisoryWaiters(t, fx.env.pool, 1)
	// team-lead's hostile re-parent authorizes against the still-old tree, then
	// queues behind the admin (PostgreSQL grants advisory waiters in order).
	leadCh := attackGoRequest(ctx, http.MethodPut, fx.server.URL+"/api/roles/viewer", fx.leadToken,
		`{"admin":"team-lead","capabilities":["*"]}`)
	waitForAdvisoryWaiters(t, fx.env.pool, 2)
	release()

	adminRes := awaitAttackResult(t, adminCh, "admin reparent")
	leadRes := awaitAttackResult(t, leadCh, "team-lead stale reparent")
	if adminRes.status != http.StatusOK {
		t.Fatalf("admin reparent status = %d, want 200: %s", adminRes.status, adminRes.body)
	}
	if leadRes.status == http.StatusForbidden {
		// A fix that re-checks authority inside the locked transaction denies the
		// stale request; the admin's revocation then stands.
		if role, err := fx.env.store.GetRole(ctx, "viewer"); err != nil || role.Admin != "admin" {
			t.Fatalf("after denied stale reparent viewer = %+v, %v; want admin parent", role, err)
		}
		return
	}

	role, err := fx.env.store.GetRole(ctx, "viewer")
	if err != nil {
		t.Fatalf("GetRole(viewer): %v", err)
	}
	if role.Admin != "admin" {
		t.Errorf("FINDING (High): admin's committed reparent of viewer to admin was overwritten by team-lead's stale-authorized PUT: viewer.admin=%q capabilities=%v (admin status %d, team-lead status %d)",
			role.Admin, role.Capabilities, adminRes.status, leadRes.status)
	}
	if fx.auth.CanManage("team-lead", "viewer") {
		t.Errorf("FINDING (High): live role tree still grants the revoked team-lead management of viewer")
	}
}
