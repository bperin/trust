package users

import (
	"net/http"
	"slices"
	"testing"
)

// TestRoleTreeMutationAttacks drives the role admin tree with cycles, missing
// parents, extra/zero roots, and in-use/child-bearing deletions. Every rejected
// mutation must leave the stored tree byte-for-byte unchanged. The role tree is
// also open to wildcard and unknown capability strings (recorded below); see
// TestWildcardSelfAssignmentRequiresTreeAuthority for their read-only effect.
func TestRoleTreeMutationAttacks(t *testing.T) {
	fx := openRBACFixture(t)
	store := fx.env.store

	setup := []struct {
		name string
		body string
	}{
		{"chain-a", `{"admin":"admin","capabilities":["series:read"]}`},
		{"chain-b", `{"admin":"chain-a","capabilities":["series:read"]}`},
		{"parent", `{"admin":"admin","capabilities":[]}`},
		{"child", `{"admin":"parent","capabilities":[]}`},
	}
	for _, role := range setup {
		fx.mustRequest(t, http.MethodPut, "/api/roles/"+role.name, fx.adminToken, role.body, http.StatusOK)
	}
	before := roleShapes(t, store)

	cases := []struct {
		name       string
		method     string
		path       string
		body       string
		wantStatus int
	}{
		{"self-cycle", http.MethodPut, "/api/roles/selfloop", `{"admin":"selfloop","capabilities":[]}`, http.StatusBadRequest},
		{"two-role cycle", http.MethodPut, "/api/roles/chain-a", `{"admin":"chain-b","capabilities":["series:read"]}`, http.StatusBadRequest},
		{"unknown parent", http.MethodPut, "/api/roles/orphan", `{"admin":"ghost","capabilities":[]}`, http.StatusBadRequest},
		{"second root", http.MethodPut, "/api/roles/root2", `{"admin":"","capabilities":["users:read"]}`, http.StatusForbidden},
		{"promote non-root child into a second root", http.MethodPut, "/api/roles/chain-b", `{"admin":"","capabilities":["series:read"]}`, http.StatusForbidden},
		{"root demoted under its own descendant", http.MethodPut, "/api/roles/admin", `{"admin":"chain-a","capabilities":[]}`, http.StatusBadRequest},
		{"delete root role that is in use", http.MethodDelete, "/api/roles/admin", "", http.StatusConflict},
		{"delete role with child roles", http.MethodDelete, "/api/roles/parent", "", http.StatusConflict},
		{"delete role held by a user", http.MethodDelete, "/api/roles/viewer", "", http.StatusConflict},
		{"delete unknown role", http.MethodDelete, "/api/roles/ghost", "", http.StatusNotFound},
		{"blank role name", http.MethodPut, "/api/roles/%20", `{"admin":"admin","capabilities":[]}`, http.StatusBadRequest},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			res := fx.request(t, tc.method, tc.path, fx.adminToken, tc.body)
			if got := res.Status; got != tc.wantStatus {
				t.Fatalf("%s %s status = %d, want %d: %s", tc.method, tc.path, got, tc.wantStatus, res.Body)
			}
			if got := roleShapes(t, store); !slices.Equal(got, before) {
				t.Errorf("roles changed after rejected mutation: got %v, want %v", got, before)
			}
			attackAssertNoSecretLeak(t, res, "test-jwt-secret", authTestPassword, fx.admin.PasswordHash, fx.adminToken)
		})
	}

	chainA, err := store.GetRole(t.Context(), "chain-a")
	if err != nil {
		t.Fatalf("GetRole(chain-a): %v", err)
	}
	if chainA.Admin != "admin" {
		t.Errorf("chain-a admin after cycle attack = %q, want admin", chainA.Admin)
	}
	roots := 0
	for _, shape := range before {
		if shape.Admin == "" {
			roots++
		}
	}
	if roots != 1 {
		t.Errorf("root role count = %d, want exactly 1", roots)
	}
}

// TestWildcardAndUnknownCapabilityStringsAccepted records that PUT /api/roles
// stores wildcard and unknown capability strings verbatim (trimmed, sorted,
// deduplicated). Wildcards are understood by trust's RoleSet (including bare
// "*" and "ns:*"); unknown scopes are inert and never advertised by the API.
func TestWildcardAndUnknownCapabilityStringsAccepted(t *testing.T) {
	fx := openRBACFixture(t)
	beforeCaps := allGrantedCapabilities()

	res := fx.mustRequest(t, http.MethodPut, "/api/roles/wild", fx.adminToken, mustJSON(t, UpsertRoleRequest{
		Admin:        "admin",
		Capabilities: []string{"users:*", "*", "  made:up  ", "users:read", "users:read", "   ", ""},
	}), http.StatusOK)
	wantCaps := []string{"*", "made:up", "users:*", "users:read"}
	if got := decodeRoleResponse(t, res).Capabilities; !slices.Equal(got, wantCaps) {
		t.Errorf("wild role capabilities = %v, want normalized %v", got, wantCaps)
	}
	stored, err := fx.env.store.GetRole(t.Context(), "wild")
	if err != nil {
		t.Fatalf("GetRole(wild): %v", err)
	}
	if !slices.Equal(stored.Capabilities, wantCaps) {
		t.Errorf("stored wild role capabilities = %v, want %v", stored.Capabilities, wantCaps)
	}

	// The API still advertises only the scopes declared by Huma operations, not
	// the arbitrary strings a role may now contain.
	perms := decodePermissionsResponse(t, fx.mustRequest(t, http.MethodGet, "/api/auth/permissions", fx.adminToken, "", http.StatusOK))
	if !slices.Equal(perms.Available, beforeCaps) {
		t.Errorf("available scopes = %v, want declared %v", perms.Available, beforeCaps)
	}

	// Assigning the wildcard role does not change the current snapshot: the new
	// role is unknown to the startup RoleSet, so the caller keeps only zero
	// capabilities until the process restarts. Full effect is covered in
	// TestWildcardSelfAssignmentRequiresTreeAuthority.
	wildUser := mustCreateUser(t, fx.env.store, CreateUserParams{
		Email: "wild-attack@example.test", PasswordHash: mustHashPassword(t, authTestPassword), Role: "wild",
	})
	wildToken := fx.loginToken(t, wildUser.Email, authTestPassword)
	if got := fx.request(t, http.MethodGet, "/api/users", wildToken, "").Status; got != http.StatusForbidden {
		t.Errorf("new wildcard role before restart on GET /api/users status = %d, want 403", got)
	}
}
