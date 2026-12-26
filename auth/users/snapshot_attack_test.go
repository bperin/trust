package users

import (
	"net/http"
	"slices"
	"testing"
)

// TestRoleCapabilityChangeRequiresRestart records the RoleSet snapshot
// semantics: roles are loaded once by NewAuth, so removing series:read from an
// existing role does NOT reject existing tokens (or new logins) until restart.
// Two users hold the edited role to prove the grant is snapshot-global, not
// per-token. Assertions pin the current behavior; this delayed revocation is a
// security weakness of the design, not desirable behavior.
func TestRoleCapabilityChangeRequiresRestart(t *testing.T) {
	fx := openRBACFixture(t)
	viewerTokens := setupSnapshotViewers(t, fx)
	assertStaleSnapshotBeforeRestart(t, fx, viewerTokens)
	assertRestartAppliesRoleCapabilities(t, fx, viewerTokens)
}

func setupSnapshotViewers(t *testing.T, fx *rbacFixture) []string {
	t.Helper()
	secondViewer := decodeUserResponse(t, fx.mustRequest(t, http.MethodPost, "/api/users", fx.adminToken,
		mustJSON(t, CreateUserRequest{Email: "viewer2@example.test", Password: "viewer2-secret", Role: "viewer"}), http.StatusCreated))
	viewer2Token := fx.loginToken(t, secondViewer.Email, "viewer2-secret")
	viewerTokens := []string{fx.viewerToken, viewer2Token}
	for i, token := range viewerTokens {
		if got := fx.request(t, http.MethodGet, "/api/series", token, "").Status; got != http.StatusOK {
			t.Fatalf("viewer %d baseline GET /api/series status = %d, want 200", i, got)
		}
	}
	return viewerTokens
}

func assertStaleSnapshotBeforeRestart(t *testing.T, fx *rbacFixture, viewerTokens []string) {
	t.Helper()
	ctx := t.Context()
	// Remove series:read from the viewer role; capability change is durable now.
	fx.mustRequest(t, http.MethodPut, "/api/roles/viewer", fx.adminToken,
		mustJSON(t, UpsertRoleRequest{Admin: "admin", Capabilities: []string{}}), http.StatusOK)
	role, err := fx.env.store.GetRole(ctx, "viewer")
	if err != nil {
		t.Fatalf("GetRole(viewer): %v", err)
	}
	if len(role.Capabilities) != 0 {
		t.Fatalf("stored viewer capabilities = %v, want empty after PUT", role.Capabilities)
	}

	// CURRENT BEHAVIOUR (finding): the running process keeps the snapshot built
	// at startup, so both users' existing tokens are still authorized.
	for i, token := range viewerTokens {
		if got := fx.request(t, http.MethodGet, "/api/series", token, "").Status; got != http.StatusOK {
			t.Errorf("viewer %d existing token before restart GET /api/series status = %d, want 200 (snapshot grants stale series:read)", i, got)
		}
		perms := decodePermissionsResponse(t, fx.request(t, http.MethodGet, "/api/auth/permissions", token, ""))
		if got, want := perms.Capabilities, []string{"series:read"}; !slices.Equal(got, want) {
			t.Errorf("viewer %d permissions before restart = %v, want stale snapshot %v", i, got, want)
		}
	}

	// A fresh login before restart still receives a token whose role is read from
	// the same stale snapshot (Login itself does not consult the RoleSet).
	reloginToken := fx.loginToken(t, fx.viewer.Email, authTestPassword)
	if got := fx.request(t, http.MethodGet, "/api/series", reloginToken, "").Status; got != http.StatusOK {
		t.Errorf("fresh login before restart GET /api/series status = %d, want 200 (stale snapshot)", got)
	}
}

func assertRestartAppliesRoleCapabilities(t *testing.T, fx *rbacFixture, viewerTokens []string) {
	t.Helper()
	// Only a rebuilt Auth (restart) reloads the role table.
	_, restarted := attackRestartAuth(t, fx.env)
	for i, token := range viewerTokens {
		res := doAuthRequest(t, http.MethodGet, restarted.URL+"/api/series", token, "")
		if got := res.Status; got != http.StatusForbidden {
			t.Errorf("viewer %d token after restart GET /api/series status = %d, want 403: %s", i, got, res.Body)
		}
		perms := decodePermissionsResponse(t, doAuthRequest(t, http.MethodGet, restarted.URL+"/api/auth/permissions", token, ""))
		if len(perms.Capabilities) != 0 {
			t.Errorf("viewer %d permissions after restart = %v, want empty", i, perms.Capabilities)
		}
	}
	// Already-minted tokens stay valid across restart; only their authorization
	// shrinks with the new snapshot.
	if got := doAuthRequest(t, http.MethodGet, restarted.URL+"/api/auth/me", fx.viewerToken, "").Status; got != http.StatusOK {
		t.Errorf("viewer token after restart GET /api/auth/me status = %d, want 200", got)
	}
	if got := doAuthRequest(t, http.MethodGet, restarted.URL+"/api/series", fx.adminToken, "").Status; got != http.StatusOK {
		t.Errorf("admin token after restart GET /api/series status = %d, want 200", got)
	}
}

// TestNewRoleAssignedAfterStartupRequiresRestart records that a role created
// through the API is persisted and assignable immediately, but the middleware
// cannot authorize it until Auth reloads its startup RoleSet. Before restart the
// user can call only bearer-only /api/auth/me and sees an empty capabilities
// list even though the stored role grants users:read.
func TestNewRoleAssignedAfterStartupRequiresRestart(t *testing.T) {
	fx := openRBACFixture(t)
	fx.mustRequest(t, http.MethodPut, "/api/roles/fresh", fx.adminToken,
		mustJSON(t, UpsertRoleRequest{Admin: "admin", Capabilities: []string{string(ScopeUsersRead)}}), http.StatusOK)
	freshUser := decodeUserResponse(t, fx.mustRequest(t, http.MethodPost, "/api/users", fx.adminToken,
		mustJSON(t, CreateUserRequest{Email: "fresh-role@example.test", Password: "fresh-secret", Role: "fresh"}), http.StatusCreated))
	freshToken := fx.loginToken(t, freshUser.Email, "fresh-secret")

	assertFreshRoleDeniedBeforeRestart(t, fx, freshToken)
	assertFreshRoleAllowedAfterRestart(t, fx, freshToken)
}

func assertFreshRoleDeniedBeforeRestart(t *testing.T, fx *rbacFixture, freshToken string) {
	t.Helper()
	// CURRENT BEHAVIOUR (finding): the DB role is authoritative for the admin
	// read endpoints only after restart; the running snapshot has never seen it.
	if got := fx.request(t, http.MethodGet, "/api/users", freshToken, "").Status; got != http.StatusForbidden {
		t.Errorf("new role before restart GET /api/users status = %d, want 403 (role unknown to snapshot)", got)
	}
	if got := fx.request(t, http.MethodGet, "/api/users/"+fx.admin.ID, freshToken, "").Status; got != http.StatusForbidden {
		t.Errorf("new role before restart GET /api/users/{id} status = %d, want 403", got)
	}
	me := fx.mustRequest(t, http.MethodGet, "/api/auth/me", freshToken, "", http.StatusOK)
	if got := decodeMeUser(t, me).Role; got != "fresh" {
		t.Errorf("new role before restart me role = %q, want fresh", got)
	}
	perms := decodePermissionsResponse(t, fx.mustRequest(t, http.MethodGet, "/api/auth/permissions", freshToken, "", http.StatusOK))
	if len(perms.Capabilities) != 0 {
		t.Errorf("new role before restart capabilities = %v, want empty (snapshot does not know role)", perms.Capabilities)
	}
	if !slices.Contains(perms.Available, string(ScopeUsersRead)) {
		t.Errorf("new role before restart available = %v, want users:read advertised", perms.Available)
	}
	// The administrator (known role) can still see the stored grant immediately.
	role, err := fx.env.store.GetRole(t.Context(), "fresh")
	if err != nil {
		t.Fatalf("GetRole(fresh): %v", err)
	}
	if got, want := role.Capabilities, []string{string(ScopeUsersRead)}; !slices.Equal(got, want) {
		t.Errorf("stored fresh role capabilities = %v, want %v", got, want)
	}
}

func assertFreshRoleAllowedAfterRestart(t *testing.T, fx *rbacFixture, freshToken string) {
	t.Helper()
	_, restarted := attackRestartAuth(t, fx.env)
	if got := doAuthRequest(t, http.MethodGet, restarted.URL+"/api/users", freshToken, "").Status; got != http.StatusOK {
		t.Errorf("new role after restart GET /api/users status = %d, want 200", got)
	}
	if got := doAuthRequest(t, http.MethodGet, restarted.URL+"/api/users/"+fx.admin.ID, freshToken, "").Status; got != http.StatusOK {
		t.Errorf("new role after restart GET /api/users/{id} status = %d, want 200", got)
	}
	perms := decodePermissionsResponse(t, doAuthRequest(t, http.MethodGet, restarted.URL+"/api/auth/permissions", freshToken, ""))
	if got, want := perms.Capabilities, []string{string(ScopeUsersRead)}; !slices.Equal(got, want) {
		t.Errorf("new role after restart capabilities = %v, want %v", got, want)
	}
}

// TestWildcardSelfAssignmentRequiresTreeAuthority replaces the old users:write
// wildcard escalation path. The operator cannot upsert a role or assign itself
// a new one, and a caller in a "*" role only receives read capabilities:
// management authority comes from the admin tree alone.
func TestWildcardSelfAssignmentRequiresTreeAuthority(t *testing.T) {
	fx := openRBACFixture(t)
	beforeRoles := roleShapes(t, fx.env.store)
	fx.mustRequest(t, http.MethodPut, "/api/roles/operator-wild", fx.operatorToken,
		mustJSON(t, UpsertRoleRequest{Admin: "admin", Capabilities: []string{"*", "made:up"}}), http.StatusForbidden)
	fx.mustRequest(t, http.MethodPatch, "/api/users/"+fx.operator.ID, fx.operatorToken,
		mustJSON(t, UpdateUserRequest{Role: attackPtr("operator-wild")}), http.StatusForbidden)
	if got := roleShapes(t, fx.env.store); !slices.Equal(got, beforeRoles) {
		t.Errorf("operator wildcard attempts changed roles = %v, want %v", got, beforeRoles)
	}

	fx.mustRequest(t, http.MethodPut, "/api/roles/wild", fx.adminToken,
		mustJSON(t, UpsertRoleRequest{Admin: "admin", Capabilities: []string{"*", "made:up"}}), http.StatusOK)
	wildUser := decodeUserResponse(t, fx.mustRequest(t, http.MethodPost, "/api/users", fx.adminToken,
		mustJSON(t, CreateUserRequest{Email: "wild-attack@example.test", Password: "wild-secret", Role: "wild"}), http.StatusCreated))
	token := fx.loginToken(t, wildUser.Email, "wild-secret")
	_, restarted := attackRestartAuth(t, fx.env)
	assertWildcardReadsButCannotManage(t, restarted.URL, token, fx.viewer.ID)
}

func assertWildcardReadsButCannotManage(t *testing.T, baseURL, token, viewerID string) {
	t.Helper()
	for _, path := range []string{"/api/users", "/api/roles", "/api/series", "/api/users/" + viewerID} {
		if got := doAuthRequest(t, http.MethodGet, baseURL+path, token, "").Status; got != http.StatusOK {
			t.Errorf("wildcard GET %s status = %d, want 200", path, got)
		}
	}
	denied := []struct {
		method string
		path   string
		body   string
	}{
		{http.MethodPut, "/api/roles/wild-spawned", `{"admin":"admin","capabilities":[]}`},
		{http.MethodPut, "/api/roles/wild", `{"admin":"admin","capabilities":[]}`},
		{http.MethodPatch, "/api/users/" + viewerID, `{"displayName":"Defaced"}`},
		{http.MethodDelete, "/api/users/" + viewerID, ""},
	}
	for _, tc := range denied {
		if got := doAuthRequest(t, tc.method, baseURL+tc.path, token, tc.body).Status; got != http.StatusForbidden {
			t.Errorf("wildcard %s %s status = %d, want 403", tc.method, tc.path, got)
		}
	}
	perms := decodePermissionsResponse(t, doAuthRequest(t, http.MethodGet, baseURL+"/api/auth/permissions", token, ""))
	wantCaps := []string{"*", "made:up"}
	if !slices.Equal(perms.Capabilities, wantCaps) {
		t.Errorf("wildcard capabilities = %v, want %v", perms.Capabilities, wantCaps)
	}
	if !slices.Equal(perms.Available, allGrantedCapabilities()) {
		t.Errorf("available scopes = %v, want declared %v", perms.Available, allGrantedCapabilities())
	}
}

// TestNamespaceWildcardGrantsOnlyItsNamespace checks that "users:*" satisfies
// users:read but not unrelated scopes or management, and that the unknown
// "made:up" capability grants nothing.
func TestNamespaceWildcardGrantsOnlyItsNamespace(t *testing.T) {
	fx := openRBACFixture(t)
	fx.mustRequest(t, http.MethodPut, "/api/roles/ns-wild", fx.adminToken,
		mustJSON(t, UpsertRoleRequest{Admin: "admin", Capabilities: []string{"users:*", "made:up"}}), http.StatusOK)
	user := decodeUserResponse(t, fx.mustRequest(t, http.MethodPost, "/api/users", fx.adminToken,
		mustJSON(t, CreateUserRequest{Email: "ns-wild@example.test", Password: "ns-wild-secret", Role: "ns-wild"}), http.StatusCreated))
	token := fx.loginToken(t, user.Email, "ns-wild-secret")

	_, restarted := attackRestartAuth(t, fx.env)
	allowed := []string{"/api/users", "/api/roles", "/api/users/" + fx.admin.ID}
	for _, path := range allowed {
		if got := doAuthRequest(t, http.MethodGet, restarted.URL+path, token, "").Status; got != http.StatusOK {
			t.Errorf("users:* role GET %s status = %d, want 200", path, got)
		}
	}
	denied := []string{"/api/series", "/api/search?q=test", "/api/correlations"}
	for _, path := range denied {
		if got := doAuthRequest(t, http.MethodGet, restarted.URL+path, token, "").Status; got != http.StatusForbidden {
			t.Errorf("users:* role GET %s status = %d, want 403", path, got)
		}
	}
	// Capabilities never authorize management: a users:* role under admin cannot
	// create a role or edit another role.
	if got := doAuthRequest(t, http.MethodPut, restarted.URL+"/api/roles/ns-made", token,
		`{"admin":"admin","capabilities":[]}`).Status; got != http.StatusForbidden {
		t.Errorf("users:* role PUT /api/roles status = %d, want 403", got)
	}
}

// TestRootCapabilityStripKeepsTreeAuthority replaces the old capability
// lockout: removing capabilities from the root role hides its read scopes but
// cannot lock the root holder out of role management, because management is
// decided by the admin tree. The root holder can restore the capability and
// reads return after the next snapshot reload.
func TestRootCapabilityStripKeepsTreeAuthority(t *testing.T) {
	env := openTestEnv(t)
	admin := mustCreateUser(t, env.store, CreateUserParams{
		Email: "sole-admin@example.test", PasswordHash: mustHashPassword(t, authTestPassword), Role: "admin",
	})
	_, initial := attackRestartAuth(t, env)
	token := loginAttackToken(t, initial.URL, admin.Email, authTestPassword)
	stripRootCapabilities(t, initial.URL, token)
	_, stripped := attackRestartAuth(t, env)
	assertRootReadsStripped(t, stripped.URL, token)
	restoreRootReadScope(t, stripped.URL, token)
	assertRootReadsRestored(t, env, token)
	assertNoUsersWriteCapability(t, env)
}

func stripRootCapabilities(t *testing.T, baseURL, token string) {
	t.Helper()
	strip := doAuthRequest(t, http.MethodPut, baseURL+"/api/roles/admin", token,
		`{"admin":"","capabilities":[]}`)
	if strip.Status != http.StatusOK {
		t.Fatalf("PUT /api/roles/admin status = %d, want 200: %s", strip.Status, strip.Body)
	}
	if got := doAuthRequest(t, http.MethodGet, baseURL+"/api/users", token, "").Status; got != http.StatusOK {
		t.Errorf("sole admin GET /api/users before restart status = %d, want 200 (stale snapshot)", got)
	}
}

func assertRootReadsStripped(t *testing.T, baseURL, token string) {
	t.Helper()
	if got := doAuthRequest(t, http.MethodGet, baseURL+"/api/users", token, "").Status; got != http.StatusForbidden {
		t.Errorf("sole admin GET /api/users after restart status = %d, want 403 (capability stripped)", got)
	}
	if got := doAuthRequest(t, http.MethodGet, baseURL+"/api/auth/me", token, "").Status; got != http.StatusOK {
		t.Errorf("sole admin GET /api/auth/me status = %d, want 200 (still authenticated)", got)
	}
}

func restoreRootReadScope(t *testing.T, baseURL, token string) {
	t.Helper()
	restore := doAuthRequest(t, http.MethodPut, baseURL+"/api/roles/admin", token,
		`{"admin":"","capabilities":["users:read"]}`)
	if restore.Status != http.StatusOK {
		t.Fatalf("root PUT /api/roles/admin after capability strip status = %d, want 200 (tree authority): %s", restore.Status, restore.Body)
	}
	if got := doAuthRequest(t, http.MethodGet, baseURL+"/api/users", token, "").Status; got != http.StatusForbidden {
		t.Errorf("sole admin GET /api/users before reload status = %d, want 403 (snapshot still empty)", got)
	}
}

func assertRootReadsRestored(t *testing.T, env *testEnv, token string) {
	t.Helper()
	_, restored := attackRestartAuth(t, env)
	if got := doAuthRequest(t, http.MethodGet, restored.URL+"/api/users", token, "").Status; got != http.StatusOK {
		t.Errorf("sole admin GET /api/users after restore + restart status = %d, want 200", got)
	}
}

func assertNoUsersWriteCapability(t *testing.T, env *testEnv) {
	t.Helper()
	roles, err := env.store.ListRoles(t.Context())
	if err != nil {
		t.Fatalf("ListRoles: %v", err)
	}
	for _, role := range roles {
		if slices.Contains(role.Capabilities, "users:write") {
			t.Errorf("role %q still grants users:write", role.Name)
		}
	}
}
