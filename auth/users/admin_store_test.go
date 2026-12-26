package users

import (
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"

	"github.com/bperin/trust/auth/httpauth"
)

func findHTTPAuthRole(roles []httpauth.Role, name string) (httpauth.Role, bool) {
	for _, role := range roles {
		if role.Name == name {
			return role, true
		}
	}
	return httpauth.Role{}, false
}

func mustHTTPAuthRole(t *testing.T, roles []httpauth.Role, name string) httpauth.Role {
	t.Helper()
	role, ok := findHTTPAuthRole(roles, name)
	if !ok {
		t.Fatalf("role %q missing from adapter list: %+v", name, roles)
	}
	return role
}

func mustAdapterRoles(t *testing.T, adapter *AdminRoleStore) []httpauth.Role {
	t.Helper()
	roles, err := adapter.ListRoles(t.Context())
	if err != nil {
		t.Fatalf("ListRoles: %v", err)
	}
	return roles
}

func mustHTTPAuthRolesResponse(t *testing.T, res authHTTPResult) []httpauth.Role {
	t.Helper()
	if res.Status != http.StatusOK {
		t.Fatalf("admin handler roles status = %d: %s", res.Status, res.Body)
	}
	var roles []httpauth.Role
	if err := json.Unmarshal(res.Body, &roles); err != nil {
		t.Fatalf("decode admin handler roles: %v: %s", err, res.Body)
	}
	return roles
}

func wantNoError(t *testing.T, label string, err error) {
	t.Helper()
	if err != nil {
		t.Errorf("%s: %v", label, err)
	}
}

func wantErrorIs(t *testing.T, label string, err, target error) {
	t.Helper()
	if !errors.Is(err, target) {
		t.Errorf("%s error = %v, want %v", label, err, target)
	}
}

func wantHTTPStatus(t *testing.T, label string, res authHTTPResult, want int) {
	t.Helper()
	if res.Status != want {
		t.Fatalf("%s status = %d, want %d: %s", label, res.Status, want, res.Body)
	}
}

func wantBodyContains(t *testing.T, label string, res authHTTPResult, want string) {
	t.Helper()
	if !strings.Contains(string(res.Body), want) {
		t.Errorf("%s body = %s, want it to contain %q", label, res.Body, want)
	}
}

func wantHTTPAuthRole(t *testing.T, label string, got httpauth.Role, wantAdmin string, wantCaps []string) {
	t.Helper()
	if got.Admin != wantAdmin || !slices.Equal(got.Capabilities, wantCaps) {
		t.Errorf("%s role = %+v, want admin %q capabilities %v", label, got, wantAdmin, wantCaps)
	}
}

func testAdminCatalog() httpauth.CapabilityCatalog {
	return httpauth.CapabilityCatalog{
		{Namespace: "users", Name: "read"}:  {},
		{Namespace: "series", Name: "read"}: {},
	}
}

func TestAdminRoleStoreAdapter(t *testing.T) {
	env := openTestEnv(t)
	adapter := NewAdminRoleStore(env.store)
	ctx := t.Context()

	wantHTTPAuthRole(t, "admin", mustHTTPAuthRole(t, mustAdapterRoles(t, adapter), "admin"), "",
		allGrantedCapabilities())

	wantNoError(t, "UpsertRole(quality)", adapter.UpsertRole(ctx, httpauth.Role{
		Name: "quality", Admin: "admin", Capabilities: []string{"users:read", "series:read"},
	}))
	stored, err := env.store.GetRole(ctx, "quality")
	wantNoError(t, "GetRole(quality)", err)
	wantQuality := RoleView{Name: "quality", Admin: "admin", Capabilities: []string{"series:read", "users:read"}}
	assertRoleViewEqual(t, "adapter-persisted quality", roleViewOf(stored), wantQuality)
	wantHTTPAuthRole(t, "quality", mustHTTPAuthRole(t, mustAdapterRoles(t, adapter), "quality"),
		"admin", wantQuality.Capabilities)

	// Domain role-tree validation still applies through the adapter.
	wantErrorIs(t, "orphan upsert", adapter.UpsertRole(ctx, httpauth.Role{Name: "orphan", Admin: "ghost"}),
		ErrUnknownRoleAdmin)
	wantErrorIs(t, "cyclic upsert", adapter.UpsertRole(ctx, httpauth.Role{Name: "quality", Admin: "quality"}),
		ErrRoleCycle)

	wantNoError(t, "DeleteRole(quality)", adapter.DeleteRole(ctx, "quality"))
	_, err = env.store.GetRole(ctx, "quality")
	wantErrorIs(t, "deleted role lookup", err, ErrRoleNotFound)
	wantErrorIs(t, "second adapter delete", adapter.DeleteRole(ctx, "quality"), ErrRoleNotFound)
}

func TestAuthAdminHandlerServesEmbeddedRolesAPI(t *testing.T) {
	fx := openRBACFixture(t)
	server := httptest.NewServer(fx.auth.AdminHandler(testAdminCatalog()))
	t.Cleanup(server.Close)

	// The embedded UI and its routes send no Authorization header, which is why
	// serve.go does not mount this handler directly.
	indexRes := doAuthRequest(t, http.MethodGet, server.URL+"/", "", "")
	wantHTTPStatus(t, "GET embedded admin index", indexRes, http.StatusOK)
	wantBodyContains(t, "embedded admin index", indexRes, `["series:read","users:read"]`)

	roles := mustHTTPAuthRolesResponse(t, doAuthRequest(t, http.MethodGet, server.URL+"/api/roles", "", ""))
	wantHTTPAuthRole(t, "admin handler list", mustHTTPAuthRole(t, roles, "admin"), "", allGrantedCapabilities())

	putRes := doAuthRequest(t, http.MethodPut, server.URL+"/api/roles", "",
		`{"Name":"quality","Admin":"admin","Capabilities":["users:read"]}`)
	wantHTTPStatus(t, "PUT /api/roles via admin handler", putRes, http.StatusOK)
	wantBodyContains(t, "admin handler PUT", putRes, `"Name":"quality"`)
	stored, err := fx.env.store.GetRole(t.Context(), "quality")
	wantNoError(t, "GetRole(quality) after admin handler PUT", err)
	if stored.Admin != "admin" || !slices.Equal(stored.Capabilities, []string{"users:read"}) {
		t.Errorf("persisted quality role = %+v, want admin with users:read", stored)
	}

	putRes = doAuthRequest(t, http.MethodPut, server.URL+"/api/roles", "",
		`{"Name":"quality","Admin":"auditor","Capabilities":[]}`)
	wantHTTPStatus(t, "PUT /api/roles update via admin handler", putRes, http.StatusOK)
	delRes := doAuthRequest(t, http.MethodDelete, server.URL+"/api/roles/quality", "", "")
	wantHTTPStatus(t, "DELETE /api/roles/quality via admin handler", delRes, http.StatusNoContent)
	_, err = fx.env.store.GetRole(t.Context(), "quality")
	wantErrorIs(t, "deleted role lookup", err, ErrRoleNotFound)
}

// TestAdminHandlerRoleEditsReloadLiveTree checks that writes through the
// embedded admin handler update the Auth serving the Huma API immediately.
func TestAdminHandlerRoleEditsReloadLiveTree(t *testing.T) {
	fx := openRBACFixture(t)
	server := httptest.NewServer(fx.auth.AdminHandler(testAdminCatalog()))
	t.Cleanup(server.Close)

	editRes := doAuthRequest(t, http.MethodPut, server.URL+"/api/roles", "",
		`{"Name":"viewer","Admin":"admin","Capabilities":[]}`)
	wantHTTPStatus(t, "embedded PUT viewer", editRes, http.StatusOK)
	if got := fx.request(t, http.MethodGet, "/api/series", fx.viewerToken, "").Status; got != http.StatusForbidden {
		t.Errorf("viewer GET /api/series after embedded role edit status = %d, want 403", got)
	}

	restoreRes := doAuthRequest(t, http.MethodPut, server.URL+"/api/roles", "",
		`{"Name":"viewer","Admin":"admin","Capabilities":["series:read"]}`)
	wantHTTPStatus(t, "embedded PUT viewer restore", restoreRes, http.StatusOK)
	if got := fx.request(t, http.MethodGet, "/api/series", fx.viewerToken, "").Status; got != http.StatusOK {
		t.Errorf("viewer GET /api/series after embedded restore status = %d, want 200", got)
	}

	createRes := doAuthRequest(t, http.MethodPut, server.URL+"/api/roles", "",
		`{"Name":"quality","Admin":"admin","Capabilities":["users:read"]}`)
	wantHTTPStatus(t, "embedded PUT quality", createRes, http.StatusOK)
	if !fx.auth.AllowsRoles([]string{"quality"}, string(ScopeUsersRead)) {
		t.Error("quality role missing from live tree after embedded PUT")
	}
	delRes := doAuthRequest(t, http.MethodDelete, server.URL+"/api/roles/quality", "", "")
	wantHTTPStatus(t, "embedded DELETE quality", delRes, http.StatusNoContent)
	if fx.auth.Capabilities("quality") != nil {
		t.Errorf("quality role still live after embedded DELETE: %v", fx.auth.Capabilities("quality"))
	}
}
