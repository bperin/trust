package users

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
)

// rbacFixture builds a server with four callers: a full root admin, a viewer
// with series:read, an auditor with users:read, and an operator whose role has
// no capabilities (the former users:write flat capability is gone; management
// authority lives in the admin tree).
type rbacFixture struct {
	env           *testEnv
	auth          *Auth
	server        *httptest.Server
	admin         User
	viewer        User
	auditor       User
	operator      User
	adminToken    string
	viewerToken   string
	auditorToken  string
	operatorToken string
}

func openRBACFixture(t *testing.T) *rbacFixture {
	t.Helper()
	env := openTestEnv(t)
	store := env.store
	ctx := t.Context()
	mustUpsertRole(t, store, "viewer", "admin", []string{"series:read"})
	mustUpsertRole(t, store, "auditor", "admin", []string{string(ScopeUsersRead)})
	mustUpsertRole(t, store, "operator", "admin", nil)
	hash := mustHashPassword(t, authTestPassword)
	admin := mustCreateUser(t, store, CreateUserParams{
		Email: "admin@example.test", DisplayName: "Ada Admin", PasswordHash: hash, Role: "admin",
	})
	viewer := mustCreateUser(t, store, CreateUserParams{
		Email: "viewer@example.test", DisplayName: "Vera Viewer", PasswordHash: hash, Role: "viewer",
	})
	auditor := mustCreateUser(t, store, CreateUserParams{
		Email: "auditor@example.test", DisplayName: "Ari Auditor", PasswordHash: hash, Role: "auditor",
	})
	operator := mustCreateUser(t, store, CreateUserParams{
		Email: "operator@example.test", DisplayName: "Ola Operator", PasswordHash: hash, Role: "operator",
	})
	auth, err := NewAuth(ctx, store, testAuthConfig())
	if err != nil {
		t.Fatalf("NewAuth: %v", err)
	}
	server := newAuthTestServer(t, auth)
	fx := &rbacFixture{
		env: env, auth: auth, server: server,
		admin: admin, viewer: viewer, auditor: auditor, operator: operator,
	}
	fx.adminToken = fx.loginToken(t, admin.Email, authTestPassword)
	fx.viewerToken = fx.loginToken(t, viewer.Email, authTestPassword)
	fx.auditorToken = fx.loginToken(t, auditor.Email, authTestPassword)
	fx.operatorToken = fx.loginToken(t, operator.Email, authTestPassword)
	return fx
}

func (f *rbacFixture) loginToken(t *testing.T, email, rawPassword string) string {
	t.Helper()
	res := doAuthRequest(t, http.MethodPost, f.server.URL+"/api/auth/login", "",
		mustJSON(t, LoginRequest{Email: email, Password: rawPassword}))
	if res.Status != http.StatusOK {
		t.Fatalf("POST /api/auth/login for %q status = %d: %s", email, res.Status, res.Body)
	}
	var payload LoginResponse
	if err := json.Unmarshal(res.Body, &payload); err != nil {
		t.Fatalf("decode login response: %v", err)
	}
	if payload.Token == "" {
		t.Fatalf("login %q returned an empty token", email)
	}
	return payload.Token
}

func (f *rbacFixture) request(t *testing.T, method, path, token, body string) authHTTPResult {
	t.Helper()
	return doAuthRequest(t, method, f.server.URL+path, token, body)
}

func (f *rbacFixture) mustRequest(t *testing.T, method, path, token, body string, wantStatus int) authHTTPResult {
	t.Helper()
	res := f.request(t, method, path, token, body)
	if got := res.Status; got != wantStatus {
		t.Fatalf("%s %s status = %d, want %d: %s", method, path, got, wantStatus, res.Body)
	}
	return res
}

func allGrantedCapabilities() []string {
	return []string{
		"correlations:read", "search:read", "series:read",
		"users:read", "writer:write",
	}
}

func mustJSON(t *testing.T, value any) string {
	t.Helper()
	raw, err := json.Marshal(value)
	if err != nil {
		t.Fatalf("encode JSON: %v", err)
	}
	return string(raw)
}

func decodeUserResponse(t *testing.T, res authHTTPResult) AdminUserView {
	t.Helper()
	var payload UserResponse
	if err := json.Unmarshal(res.Body, &payload); err != nil {
		t.Fatalf("decode user response: %v: %s", err, res.Body)
	}
	return payload.User
}

func decodeUsersResponse(t *testing.T, res authHTTPResult) UsersResponse {
	t.Helper()
	var payload UsersResponse
	if err := json.Unmarshal(res.Body, &payload); err != nil {
		t.Fatalf("decode users response: %v: %s", err, res.Body)
	}
	return payload
}

func decodeRoleResponse(t *testing.T, res authHTTPResult) RoleView {
	t.Helper()
	var payload RoleResponse
	if err := json.Unmarshal(res.Body, &payload); err != nil {
		t.Fatalf("decode role response: %v: %s", err, res.Body)
	}
	return payload.Role
}

func decodeRolesResponse(t *testing.T, res authHTTPResult) RolesResponse {
	t.Helper()
	var payload RolesResponse
	if err := json.Unmarshal(res.Body, &payload); err != nil {
		t.Fatalf("decode roles response: %v: %s", err, res.Body)
	}
	return payload
}

func decodePermissionsResponse(t *testing.T, res authHTTPResult) PermissionsResponse {
	t.Helper()
	var payload PermissionsResponse
	if err := json.Unmarshal(res.Body, &payload); err != nil {
		t.Fatalf("decode permissions response: %v: %s", err, res.Body)
	}
	return payload
}

func assertAdminUserEqual(t *testing.T, label string, got, want AdminUserView) {
	t.Helper()
	if got.ID != want.ID || got.Email != want.Email || got.DisplayName != want.DisplayName ||
		got.Role != want.Role || got.Status != want.Status || got.AuthVersion != want.AuthVersion ||
		got.Bootstrap != want.Bootstrap ||
		!got.CreatedAt.Equal(want.CreatedAt) || !got.UpdatedAt.Equal(want.UpdatedAt) {
		t.Errorf("%s user = %+v, want %+v", label, got, want)
	}
}

// assertNoPasswordMaterial fails when a user payload echoes the stored hash or
// any password-shaped field.
func assertNoPasswordMaterial(t *testing.T, res authHTTPResult, hash string) {
	t.Helper()
	body := string(res.Body)
	if strings.Contains(strings.ToLower(body), "password") {
		t.Errorf("response leaked a password field: %s", body)
	}
	if hash != "" && strings.Contains(body, hash) {
		t.Errorf("response leaked the stored password hash: %s", body)
	}
}

func findUserView(users []AdminUserView, id string) (AdminUserView, bool) {
	for _, user := range users {
		if user.ID == id {
			return user, true
		}
	}
	return AdminUserView{}, false
}

func assertRoleViewEqual(t *testing.T, label string, got, want RoleView) {
	t.Helper()
	if got.Name != want.Name || got.Admin != want.Admin {
		t.Errorf("%s role = %+v, want %+v", label, got, want)
		return
	}
	if !slices.Equal(got.Capabilities, want.Capabilities) {
		t.Errorf("%s role capabilities = %v, want %v", label, got.Capabilities, want.Capabilities)
	}
}

func findRoleView(roles []RoleView, name string) (RoleView, bool) {
	for _, role := range roles {
		if role.Name == name {
			return role, true
		}
	}
	return RoleView{}, false
}

func TestRBACEndpointsRequireBearerToken(t *testing.T) {
	fx := openRBACFixture(t)
	cases := []struct {
		name   string
		method string
		path   string
		body   string
	}{
		{"list roles", http.MethodGet, "/api/roles", ""},
		{"upsert role", http.MethodPut, "/api/roles/newrole", `{"admin":"admin","capabilities":[]}`},
		{"delete role", http.MethodDelete, "/api/roles/viewer", ""},
		{"list users", http.MethodGet, "/api/users", ""},
		{"create user", http.MethodPost, "/api/users", `{"email":"new@example.test","password":"pw","role":"viewer"}`},
		{"get user", http.MethodGet, "/api/users/" + fx.viewer.ID, ""},
		{"update user", http.MethodPatch, "/api/users/" + fx.viewer.ID, `{"displayName":"Changed"}`},
		{"delete user", http.MethodDelete, "/api/users/" + fx.viewer.ID, ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			res := fx.request(t, tc.method, tc.path, "", tc.body)
			if got := res.Status; got != http.StatusUnauthorized {
				t.Fatalf("%s %s status = %d, want 401: %s", tc.method, tc.path, got, res.Body)
			}
			assertChallenge(t, res, true)
		})
	}
	if _, err := fx.env.store.GetUser(t.Context(), fx.viewer.ID); err != nil {
		t.Errorf("unauthenticated delete removed the viewer: %v", err)
	}
	if _, err := fx.env.store.GetRole(t.Context(), "newrole"); err == nil {
		t.Error("unauthenticated upsert created the newrole role")
	}
}

func TestRBACEndpointsEnforceScopes(t *testing.T) {
	fx := openRBACFixture(t)
	cases := []struct {
		name       string
		method     string
		path       string
		token      string
		body       string
		wantStatus int
	}{
		{"viewer cannot list users", http.MethodGet, "/api/users", fx.viewerToken, "", http.StatusForbidden},
		{"viewer cannot create users", http.MethodPost, "/api/users", fx.viewerToken, `{"email":"viewer-made@example.test","password":"pw","role":"viewer"}`, http.StatusForbidden},
		{"viewer cannot list roles", http.MethodGet, "/api/roles", fx.viewerToken, "", http.StatusForbidden},
		{"viewer cannot upsert roles", http.MethodPut, "/api/roles/viewer", fx.viewerToken, `{"admin":"admin","capabilities":[]}`, http.StatusForbidden},
		{"auditor reads users", http.MethodGet, "/api/users", fx.auditorToken, "", http.StatusOK},
		{"auditor reads roles", http.MethodGet, "/api/roles", fx.auditorToken, "", http.StatusOK},
		{"auditor cannot create users", http.MethodPost, "/api/users", fx.auditorToken, `{"email":"auditor-made@example.test","password":"pw","role":"viewer"}`, http.StatusForbidden},
		{"auditor cannot update users", http.MethodPatch, "/api/users/" + fx.viewer.ID, fx.auditorToken, `{"displayName":"Changed"}`, http.StatusForbidden},
		{"auditor cannot delete users", http.MethodDelete, "/api/users/" + fx.viewer.ID, fx.auditorToken, "", http.StatusForbidden},
		{"auditor cannot upsert roles", http.MethodPut, "/api/roles/auditor", fx.auditorToken, `{"admin":"admin","capabilities":["users:read"]}`, http.StatusForbidden},
		{"auditor cannot delete roles", http.MethodDelete, "/api/roles/viewer", fx.auditorToken, "", http.StatusForbidden},
		{"operator cannot list users", http.MethodGet, "/api/users", fx.operatorToken, "", http.StatusForbidden},
		{"operator cannot list roles", http.MethodGet, "/api/roles", fx.operatorToken, "", http.StatusForbidden},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			res := fx.request(t, tc.method, tc.path, tc.token, tc.body)
			if got := res.Status; got != tc.wantStatus {
				t.Fatalf("%s %s status = %d, want %d: %s", tc.method, tc.path, got, tc.wantStatus, res.Body)
			}
			if tc.wantStatus == http.StatusForbidden {
				assertChallenge(t, res, false)
			}
		})
	}
	viewerRole, err := fx.env.store.GetRole(t.Context(), "viewer")
	if err != nil {
		t.Fatalf("GetRole(viewer): %v", err)
	}
	if got, want := viewerRole.Capabilities, []string{"series:read"}; !slices.Equal(got, want) {
		t.Errorf("failed role upsert changed viewer capabilities = %v, want %v", got, want)
	}
}

// TestCapabilitiesDoNotGrantManagement pins roles-first authority: a role that
// holds every read capability (via the bare "*" wildcard) still cannot create,
// update, or delete users or roles while it sits under admin without being
// anyone's admin parent. Only tree position grants management.
func TestCapabilitiesDoNotGrantManagement(t *testing.T) {
	fx := openRBACFixture(t)
	fx.mustRequest(t, http.MethodPut, "/api/roles/allcaps", fx.adminToken,
		mustJSON(t, UpsertRoleRequest{Admin: "admin", Capabilities: []string{"*"}}), http.StatusOK)
	user := decodeUserResponse(t, fx.mustRequest(t, http.MethodPost, "/api/users", fx.adminToken,
		mustJSON(t, CreateUserRequest{Email: "allcaps@example.test", Password: "allcaps-secret", Role: "allcaps"}), http.StatusCreated))
	_, restarted := attackRestartAuth(t, fx.env)
	token := loginAttackToken(t, restarted.URL, user.Email, "allcaps-secret")

	for _, path := range []string{"/api/users", "/api/roles", "/api/series"} {
		if got := doAuthRequest(t, http.MethodGet, restarted.URL+path, token, "").Status; got != http.StatusOK {
			t.Errorf("allcaps GET %s status = %d, want 200 (the wildcard grants reads)", path, got)
		}
	}
	denied := []struct {
		name   string
		method string
		path   string
		body   string
	}{
		{"edit viewer role", http.MethodPut, "/api/roles/viewer", `{"admin":"admin","capabilities":["series:read"]}`},
		{"create role under admin", http.MethodPut, "/api/roles/allcaps-child", `{"admin":"admin","capabilities":[]}`},
		{"delete auditor role", http.MethodDelete, "/api/roles/auditor", ""},
		{"create user", http.MethodPost, "/api/users", `{"email":"allcaps-made@example.test","password":"pw","role":"viewer"}`},
		{"patch another user", http.MethodPatch, "/api/users/" + fx.viewer.ID, `{"displayName":"Defaced"}`},
		{"self-promote to admin", http.MethodPatch, "/api/users/" + user.ID, `{"role":"admin"}`},
		{"delete another user", http.MethodDelete, "/api/users/" + fx.viewer.ID, ""},
	}
	for _, tc := range denied {
		t.Run(tc.name, func(t *testing.T) {
			res := doAuthRequest(t, tc.method, restarted.URL+tc.path, token, tc.body)
			if got := res.Status; got != http.StatusForbidden {
				t.Fatalf("%s %s status = %d, want 403: %s", tc.method, tc.path, got, res.Body)
			}
			assertChallenge(t, res, false)
		})
	}
}
