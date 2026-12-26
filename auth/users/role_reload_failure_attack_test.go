package users

import (
	"context"
	"net/http"
	"testing"
)

// commitWithoutReload simulates the documented failure mode of a role write:
// the handler's Store mutation committed, then ReloadRoles failed (a DB error
// or a canceled request context — the handler answers 500 and leaves the write
// committed). The live tree deliberately stays on the previous snapshot.
func commitWithoutReload(t *testing.T, fx *rbacFixture, role Role) {
	t.Helper()
	if _, err := fx.env.store.UpsertRole(t.Context(), role); err != nil {
		t.Fatalf("committed role write %+v: %v", role, err)
	}
	canceled, cancel := context.WithCancel(t.Context())
	cancel()
	if err := fx.auth.ReloadRoles(canceled); err == nil {
		t.Fatal("ReloadRoles with a canceled context = nil, want an error (reload failure not simulated)")
	}
}

// TestFailedReloadKeepsRevokedAuthorityLive is a FINDING test (Medium/High).
// A role write that commits and then fails its live reload returns 500 but
// leaves the old RoleSet active. Authorization reads the live tree, so a
// revocation that is already durable in Postgres keeps being honored: existing
// tokens keep a removed capability, and a manager re-parented away from a role
// can still rewrite it and re-parent it back.
func TestFailedReloadKeepsRevokedAuthorityLive(t *testing.T) {
	t.Run("removed capability stays live", func(t *testing.T) {
		fx := openRBACFixture(t)
		// Admin's PUT /api/roles/viewer removed series:read in the DB; reload failed.
		commitWithoutReload(t, fx, Role{Name: "viewer", Admin: "admin", Capabilities: []string{}})

		res := fx.request(t, http.MethodGet, "/api/series", fx.viewerToken, "")
		if res.Status != http.StatusForbidden {
			t.Errorf("FINDING (Medium): after committed capability removal + failed reload, existing viewer token GET /api/series = %d, want 403: %s", res.Status, res.Body)
		}
	})

	t.Run("revoked manager re-parents the role back", func(t *testing.T) {
		fx := openDelegationAttackFixture(t)
		// Admin's PUT re-parented viewer to admin; the write committed, reload failed.
		commitWithoutReload(t, fx.rbacFixture, Role{Name: "viewer", Admin: "admin", Capabilities: []string{"series:read"}})
		if !fx.auth.CanManage("team-lead", "viewer") {
			t.Fatal("setup: stale live tree no longer grants team-lead viewer (reload unexpectedly succeeded?)")
		}

		res := fx.request(t, http.MethodPut, "/api/roles/viewer", fx.leadToken,
			`{"admin":"team-lead","capabilities":["*"]}`)
		if res.Status != http.StatusForbidden {
			t.Errorf("FINDING (Medium): after committed reparent + failed reload, revoked team-lead PUT /api/roles/viewer = %d, want 403: %s", res.Status, res.Body)
		}
	})
}
