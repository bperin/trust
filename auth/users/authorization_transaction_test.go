package users

import (
	"context"
	"errors"
	"net/http"
	"slices"
	"testing"

	"github.com/bperin/trust/auth/password"
)

// TestDelegatedCapabilitySubsetWildcardSemantics pins the F3 delegation rule:
// a non-root manager may grant only capabilities its own role already holds,
// with the same wildcard meaning used by capability checks (users:* covers
// users:read and users:*; only a caller holding "*" may delegate "*").
func TestDelegatedCapabilitySubsetWildcardSemantics(t *testing.T) {
	fx := openRBACFixture(t)
	ctx := t.Context()
	fx.mustRequest(t, http.MethodPut, "/api/roles/scoped-lead", fx.adminToken,
		mustJSON(t, UpsertRoleRequest{Admin: "admin", Capabilities: []string{"users:*"}}), http.StatusOK)
	fx.mustRequest(t, http.MethodPut, "/api/roles/viewer", fx.adminToken,
		mustJSON(t, UpsertRoleRequest{Admin: "scoped-lead", Capabilities: []string{"series:read"}}), http.StatusOK)
	fx.mustRequest(t, http.MethodPost, "/api/users", fx.adminToken,
		mustJSON(t, CreateUserRequest{Email: "scoped-lead@example.test", Password: "scoped-secret", Role: "scoped-lead"}), http.StatusCreated)
	token := fx.loginToken(t, "scoped-lead@example.test", "scoped-secret")

	denied := []struct {
		name string
		path string
		body string
	}{
		{"bare wildcard is above users:*", "/api/roles/viewer", `{"admin":"scoped-lead","capabilities":["*"]}`},
		{"other namespace is not covered", "/api/roles/viewer", `{"admin":"scoped-lead","capabilities":["series:read"]}`},
		{"child bare wildcard is above users:*", "/api/roles/scoped-wild", `{"admin":"scoped-lead","capabilities":["*"]}`},
		{"child other namespace is not covered", "/api/roles/scoped-writer", `{"admin":"scoped-lead","capabilities":["writer:write"]}`},
	}
	for _, tc := range denied {
		if got := fx.request(t, http.MethodPut, tc.path, token, tc.body); got.Status != http.StatusForbidden {
			t.Errorf("%s: PUT %s status = %d, want 403: %s", tc.name, tc.path, got.Status, got.Body)
		}
	}
	allowed := []struct {
		name string
		path string
		body string
	}{
		{"exact scope covered by namespace wildcard", "/api/roles/viewer", `{"admin":"scoped-lead","capabilities":["users:read"]}`},
		{"namespace wildcard covers itself", "/api/roles/viewer", `{"admin":"scoped-lead","capabilities":["users:*"]}`},
		{"child creation within held namespace", "/api/roles/scoped-child", `{"admin":"scoped-lead","capabilities":["users:read"]}`},
	}
	for _, tc := range allowed {
		if got := fx.request(t, http.MethodPut, tc.path, token, tc.body); got.Status != http.StatusOK {
			t.Errorf("%s: PUT %s status = %d, want 200: %s", tc.name, tc.path, got.Status, got.Body)
		}
	}
	viewerRole, err := fx.env.store.GetRole(ctx, "viewer")
	if err != nil {
		t.Fatalf("GetRole(viewer): %v", err)
	}
	if want := []string{"users:*"}; !slices.Equal(viewerRole.Capabilities, want) {
		t.Errorf("viewer capabilities = %v, want %v", viewerRole.Capabilities, want)
	}
	for _, name := range []string{"scoped-wild", "scoped-writer"} {
		if _, err := fx.env.store.GetRole(ctx, name); !errors.Is(err, ErrRoleNotFound) {
			t.Errorf("denied child role %q lookup error = %v, want %v", name, err, ErrRoleNotFound)
		}
	}

	// A non-root caller holding the bare wildcard may delegate it.
	fx.mustRequest(t, http.MethodPut, "/api/roles/wild-lead", fx.adminToken,
		mustJSON(t, UpsertRoleRequest{Admin: "admin", Capabilities: []string{"*"}}), http.StatusOK)
	fx.mustRequest(t, http.MethodPut, "/api/roles/auditor", fx.adminToken,
		mustJSON(t, UpsertRoleRequest{Admin: "wild-lead", Capabilities: []string{"users:read"}}), http.StatusOK)
	fx.mustRequest(t, http.MethodPost, "/api/users", fx.adminToken,
		mustJSON(t, CreateUserRequest{Email: "wild-lead@example.test", Password: "wild-secret", Role: "wild-lead"}), http.StatusCreated)
	wildToken := fx.loginToken(t, "wild-lead@example.test", "wild-secret")
	fx.mustRequest(t, http.MethodPut, "/api/roles/auditor", wildToken,
		mustJSON(t, UpsertRoleRequest{Admin: "wild-lead", Capabilities: []string{"*"}}), http.StatusOK)
	fx.mustRequest(t, http.MethodPut, "/api/roles/wild-child", wildToken,
		mustJSON(t, UpsertRoleRequest{Admin: "wild-lead", Capabilities: []string{"*"}}), http.StatusOK)
}

// TestFailedReloadDegradesAuthorityUntilRootRepairs checks the F4 recovery
// path: a failed reload denies capability-gated reads, and a root role write
// re-checks locked rows, reloads successfully, and restores live authority.
func TestFailedReloadDegradesAuthorityUntilRootRepairs(t *testing.T) {
	fx := openRBACFixture(t)
	ctx := t.Context()
	if _, err := fx.env.store.UpsertRole(ctx, Role{Name: "viewer", Admin: "admin", Capabilities: []string{}}); err != nil {
		t.Fatalf("commit role write: %v", err)
	}
	canceled, cancel := context.WithCancel(ctx)
	cancel()
	if err := fx.auth.ReloadRoles(canceled); err == nil {
		t.Fatal("ReloadRoles with canceled context = nil, want an error")
	}
	if got := fx.request(t, http.MethodGet, "/api/series", fx.viewerToken, "").Status; got != http.StatusForbidden {
		t.Errorf("viewer GET /api/series while degraded status = %d, want 403", got)
	}
	perms := decodePermissionsResponse(t, fx.mustRequest(t, http.MethodGet, "/api/auth/permissions", fx.viewerToken, "", http.StatusOK))
	if len(perms.Capabilities) != 0 {
		t.Errorf("viewer capabilities while degraded = %v, want empty", perms.Capabilities)
	}

	fx.mustRequest(t, http.MethodPut, "/api/roles/viewer", fx.adminToken,
		mustJSON(t, UpsertRoleRequest{Admin: "admin", Capabilities: []string{"series:read"}}), http.StatusOK)
	if got := fx.request(t, http.MethodGet, "/api/series", fx.viewerToken, "").Status; got != http.StatusOK {
		t.Errorf("viewer GET /api/series after root repair status = %d, want 200", got)
	}
	perms = decodePermissionsResponse(t, fx.mustRequest(t, http.MethodGet, "/api/auth/permissions", fx.viewerToken, "", http.StatusOK))
	if !slices.Equal(perms.Capabilities, []string{"series:read"}) {
		t.Errorf("viewer capabilities after repair = %v, want [series:read]", perms.Capabilities)
	}
}

// TestMultiFieldUserPatchIsAtomic checks that a patch touching display name,
// role, status, and password rolls back as one unit and writes its audit
// events in field order with the expected auth_version bumps.
func TestMultiFieldUserPatchIsAtomic(t *testing.T) {
	fx := openRBACFixture(t)
	before := storedUser(t, fx.env.store, fx.viewer.ID)
	beforeEvents := eventKinds(listEvents(t, fx.env.store, fx.viewer.ID))
	bad := `{"displayName":"Should Roll Back","role":"ghost","status":"disabled","password":"new-secret"}`
	fx.mustRequest(t, http.MethodPatch, "/api/users/"+fx.viewer.ID, fx.adminToken, bad, http.StatusNotFound)
	after := storedUser(t, fx.env.store, fx.viewer.ID)
	if after.DisplayName != before.DisplayName || after.Role != before.Role || after.Status != before.Status || after.AuthVersion != before.AuthVersion {
		t.Errorf("failed multi-field patch changed user = %+v, want %+v", after, before)
	}
	if after.PasswordHash != before.PasswordHash {
		t.Error("failed multi-field patch changed the password hash")
	}
	if got := eventKinds(listEvents(t, fx.env.store, fx.viewer.ID)); !slices.Equal(got, beforeEvents) {
		t.Errorf("failed multi-field patch wrote events = %v, want %v", got, beforeEvents)
	}

	good := `{"displayName":"Changed Name","role":"auditor","status":"disabled","password":"new-secret"}`
	patched := decodeUserResponse(t, fx.mustRequest(t, http.MethodPatch, "/api/users/"+fx.viewer.ID, fx.adminToken, good, http.StatusOK))
	if patched.DisplayName != "Changed Name" || patched.Role != "auditor" || patched.Status != string(StatusDisabled) {
		t.Errorf("multi-field patch result = %+v, want Changed Name/auditor/disabled", patched)
	}
	if got, want := patched.AuthVersion, before.AuthVersion+3; got != want {
		t.Errorf("multi-field patch authVersion = %d, want %d", got, want)
	}
	wantKinds := append(slices.Clone(beforeEvents),
		"user.display_name_changed", "user.role_changed", "user.status_changed", "user.password_changed")
	if got := eventKinds(listEvents(t, fx.env.store, fx.viewer.ID)); !slices.Equal(got, wantKinds) {
		t.Errorf("multi-field patch events = %v, want %v", got, wantKinds)
	}
	stored := storedUser(t, fx.env.store, fx.viewer.ID)
	if stored.PasswordHash == before.PasswordHash || password.Verify(stored.PasswordHash, "new-secret") != nil {
		t.Error("multi-field patch did not store the new password hash")
	}
	fx.mustRequest(t, http.MethodPatch, "/api/users/"+fx.viewer.ID, fx.adminToken, `{"status":"active"}`, http.StatusOK)
	fx.loginToken(t, fx.viewer.Email, "new-secret")
}

// TestBootstrapAdminProvisionsFinalRootAdmin pins the F5 semantics: the
// provisioning path used by trustauth init creates a final (non-bootstrap)
// root admin so the next BootBootstrapAdmin starts cleanly.
func TestBootstrapAdminProvisionsFinalRootAdmin(t *testing.T) {
	env := openTestEnv(t)
	seeded, created, err := BootstrapAdmin(t.Context(), env.store, "final@example.test:final-secret")
	if err != nil || !created {
		t.Fatalf("BootstrapAdmin created=%v err=%v, want created", created, err)
	}
	if seeded.Bootstrap {
		t.Error("BootstrapAdmin created an armed bootstrap account, want a final root admin")
	}
	out, err := BootBootstrapAdmin(t.Context(), env.store, "final@example.test:final-secret")
	if err != nil {
		t.Fatalf("BootBootstrapAdmin after final provisioning: %v", err)
	}
	if out.Armed || out.Created || out.SignedAway {
		t.Errorf("boot outcome after final provisioning = %+v, want a clean no-op", out)
	}
}
