package users

import (
	"net/http"
	"slices"
	"strings"
	"testing"
)

func roleNames(roles []RoleView) []string {
	names := make([]string, 0, len(roles))
	for _, role := range roles {
		names = append(names, role.Name)
	}
	return names
}

func seededRoleNames() []string {
	return []string{"admin", "auditor", "operator", "viewer"}
}

func TestAdminRoleCRUD(t *testing.T) {
	fx := openRBACFixture(t)
	ctx := t.Context()
	adminCaps := allGrantedCapabilities()

	listRes := fx.mustRequest(t, http.MethodGet, "/api/roles", fx.adminToken, "", http.StatusOK)
	list := decodeRolesResponse(t, listRes)
	if got, want := roleNames(list.Roles), seededRoleNames(); !slices.Equal(got, want) {
		t.Fatalf("role names = %v, want %v", got, want)
	}
	adminRole, ok := findRoleView(list.Roles, "admin")
	if !ok {
		t.Fatal("seeded admin role missing from list")
	}
	assertRoleViewEqual(t, "seeded admin", adminRole, RoleView{Name: "admin", Admin: "", Capabilities: adminCaps})

	upsertRes := fx.mustRequest(t, http.MethodPut, "/api/roles/quality", fx.adminToken, mustJSON(t, UpsertRoleRequest{
		Admin: "admin", Capabilities: []string{"users:read", "series:read", "users:read"},
	}), http.StatusOK)
	wantCreated := RoleView{Name: "quality", Admin: "admin", Capabilities: []string{"series:read", "users:read"}}
	assertRoleViewEqual(t, "upsert new", decodeRoleResponse(t, upsertRes), wantCreated)
	stored, err := fx.env.store.GetRole(ctx, "quality")
	if err != nil {
		t.Fatalf("GetRole(quality): %v", err)
	}
	assertRoleViewEqual(t, "persisted new role", roleViewOf(stored), wantCreated)

	upsertRes = fx.mustRequest(t, http.MethodPut, "/api/roles/quality", fx.adminToken, mustJSON(t, UpsertRoleRequest{
		Admin: "auditor", Capabilities: []string{},
	}), http.StatusOK)
	wantUpdated := RoleView{Name: "quality", Admin: "auditor", Capabilities: []string{}}
	assertRoleViewEqual(t, "upsert updated", decodeRoleResponse(t, upsertRes), wantUpdated)
	stored, err = fx.env.store.GetRole(ctx, "quality")
	if err != nil {
		t.Fatalf("GetRole(quality) after update: %v", err)
	}
	assertRoleViewEqual(t, "persisted updated role", roleViewOf(stored), wantUpdated)

	list = decodeRolesResponse(t, fx.mustRequest(t, http.MethodGet, "/api/roles", fx.adminToken, "", http.StatusOK))
	listed, ok := findRoleView(list.Roles, "quality")
	if !ok {
		t.Fatal("updated role missing from list")
	}
	assertRoleViewEqual(t, "listed updated role", listed, wantUpdated)

	deleteRes := fx.mustRequest(t, http.MethodDelete, "/api/roles/quality", fx.adminToken, "", http.StatusNoContent)
	if len(deleteRes.Body) != 0 {
		t.Errorf("delete role response body = %q, want empty", deleteRes.Body)
	}
	fx.mustRequest(t, http.MethodDelete, "/api/roles/quality", fx.adminToken, "", http.StatusNotFound)

	// A role held by a user cannot be deleted.
	fx.mustRequest(t, http.MethodDelete, "/api/roles/viewer", fx.adminToken, "", http.StatusConflict)

	// A role with a child role cannot be deleted.
	fx.mustRequest(t, http.MethodPut, "/api/roles/parent", fx.adminToken, mustJSON(t, UpsertRoleRequest{
		Admin: "admin", Capabilities: []string{},
	}), http.StatusOK)
	fx.mustRequest(t, http.MethodPut, "/api/roles/child", fx.adminToken, mustJSON(t, UpsertRoleRequest{
		Admin: "parent", Capabilities: []string{},
	}), http.StatusOK)
	fx.mustRequest(t, http.MethodDelete, "/api/roles/parent", fx.adminToken, "", http.StatusConflict)
	fx.mustRequest(t, http.MethodDelete, "/api/roles/child", fx.adminToken, "", http.StatusNoContent)
	fx.mustRequest(t, http.MethodDelete, "/api/roles/parent", fx.adminToken, "", http.StatusNoContent)
}

func TestAdminRoleValidation(t *testing.T) {
	fx := openRBACFixture(t)
	cases := []struct {
		name       string
		method     string
		path       string
		body       string
		wantStatus int
	}{
		{"unknown admin parent is bad request", http.MethodPut, "/api/roles/orphan",
			`{"admin":"ghost","capabilities":[]}`, http.StatusBadRequest},
		{"self cycle is bad request", http.MethodPut, "/api/roles/loop",
			`{"admin":"loop","capabilities":[]}`, http.StatusBadRequest},
		{"second root is refused before tree validation", http.MethodPut, "/api/roles/root2",
			`{"admin":"","capabilities":[]}`, http.StatusForbidden},
		{"blank role name is bad request", http.MethodPut, "/api/roles/%20",
			`{"admin":"admin","capabilities":[]}`, http.StatusBadRequest},
		{"missing admin is unprocessable", http.MethodPut, "/api/roles/no-admin",
			`{"capabilities":[]}`, http.StatusUnprocessableEntity},
		{"malformed JSON is bad request", http.MethodPut, "/api/roles/bad-json",
			`{"admin":`, http.StatusBadRequest},
		{"delete unknown role is not found", http.MethodDelete, "/api/roles/ghost", "", http.StatusNotFound},
		{"delete blank role name is bad request", http.MethodDelete, "/api/roles/%20", "", http.StatusBadRequest},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			res := fx.request(t, tc.method, tc.path, fx.adminToken, tc.body)
			if got := res.Status; got != tc.wantStatus {
				t.Fatalf("%s %s status = %d, want %d: %s", tc.method, tc.path, got, tc.wantStatus, res.Body)
			}
		})
	}
	list := decodeRolesResponse(t, fx.mustRequest(t, http.MethodGet, "/api/roles", fx.adminToken, "", http.StatusOK))
	if got, want := roleNames(list.Roles), seededRoleNames(); !slices.Equal(got, want) {
		t.Errorf("failed role writes changed roles = %v, want %v", got, want)
	}
}

func TestRBACScopesAdvertisedAndGranted(t *testing.T) {
	fx := openRBACFixture(t)
	doc := loadServedOpenAPI(t, fx.server.URL)
	wantAll := allGrantedCapabilities()
	if got := declaredBearerScopes(doc); !slices.Equal(got, wantAll) {
		t.Fatalf("declared bearer scopes = %v, want %v", got, wantAll)
	}

	operations := []struct {
		method      string
		path        string
		operationID string
	}{
		{http.MethodGet, "/api/roles", "listRoles"},
		{http.MethodPut, "/api/roles/{name}", "upsertRole"},
		{http.MethodDelete, "/api/roles/{name}", "deleteRole"},
		{http.MethodGet, "/api/users", "listUsers"},
		{http.MethodPost, "/api/users", "createUser"},
		{http.MethodGet, "/api/users/{id}", "getUser"},
		{http.MethodPatch, "/api/users/{id}", "updateUser"},
		{http.MethodDelete, "/api/users/{id}", "deleteUser"},
	}
	for _, want := range operations {
		op, ok := doc.Paths[want.path][strings.ToLower(want.method)]
		if !ok {
			t.Fatalf("operation %s %s missing from served OpenAPI", want.method, want.path)
		}
		if op.OperationID != want.operationID {
			t.Errorf("%s %s operationId = %q, want %q", want.method, want.path, op.OperationID, want.operationID)
		}
		if !slices.Equal(op.Tags, []string{"users"}) {
			t.Errorf("%s %s tags = %v, want [users]", want.method, want.path, op.Tags)
		}
	}

	adminPerms := decodePermissionsResponse(t, fx.mustRequest(t, http.MethodGet, "/api/auth/permissions", fx.adminToken, "", http.StatusOK))
	if !slices.Equal(adminPerms.Capabilities, wantAll) {
		t.Errorf("admin capabilities = %v, want %v", adminPerms.Capabilities, wantAll)
	}
	if !slices.Equal(adminPerms.Available, wantAll) {
		t.Errorf("available capabilities = %v, want %v", adminPerms.Available, wantAll)
	}
	auditorPerms := decodePermissionsResponse(t, fx.mustRequest(t, http.MethodGet, "/api/auth/permissions", fx.auditorToken, "", http.StatusOK))
	if want := []string{"users:read"}; !slices.Equal(auditorPerms.Capabilities, want) {
		t.Errorf("auditor capabilities = %v, want %v", auditorPerms.Capabilities, want)
	}
	if !slices.Equal(auditorPerms.Available, wantAll) {
		t.Errorf("auditor available capabilities = %v, want %v", auditorPerms.Available, wantAll)
	}
}
