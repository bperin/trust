package users

import (
	"net/http"
	"slices"
	"testing"
)

func wantString(t *testing.T, label, got, want string) {
	t.Helper()
	if got != want {
		t.Errorf("%s = %q, want %q", label, got, want)
	}
}

func wantInt32(t *testing.T, label string, got, want int32) {
	t.Helper()
	if got != want {
		t.Errorf("%s = %d, want %d", label, got, want)
	}
}

func wantTrue(t *testing.T, label string, ok bool) {
	t.Helper()
	if !ok {
		t.Errorf("%s = false, want true", label)
	}
}

func storedUser(t *testing.T, store *Store, id string) User {
	t.Helper()
	user, err := store.GetUser(t.Context(), id)
	if err != nil {
		t.Fatalf("GetUser(%q): %v", id, err)
	}
	return user
}

func (f *rbacFixture) expectLoginStatus(t *testing.T, email, rawPassword string, wantStatus int) {
	t.Helper()
	res := doAuthRequest(t, http.MethodPost, f.server.URL+"/api/auth/login", "",
		mustJSON(t, LoginRequest{Email: email, Password: rawPassword}))
	if res.Status != wantStatus {
		t.Fatalf("POST /api/auth/login for %q status = %d, want %d: %s", email, res.Status, wantStatus, res.Body)
	}
}

func TestAdminUserLifecycle(t *testing.T) {
	fx := openRBACFixture(t)
	createRes := fx.mustRequest(t, http.MethodPost, "/api/users", fx.adminToken, mustJSON(t, CreateUserRequest{
		Email: "  Nina@Example.Test ", Password: "nina-secret", DisplayName: "Nina New", Role: "viewer",
	}), http.StatusCreated)
	created := decodeUserResponse(t, createRes)
	wantTrue(t, "created id present", created.ID != "")
	wantString(t, "created email", created.Email, "nina@example.test")
	wantString(t, "created displayName", created.DisplayName, "Nina New")
	wantString(t, "created role", created.Role, "viewer")
	wantString(t, "created status", created.Status, string(StatusActive))
	wantInt32(t, "created authVersion", created.AuthVersion, 1)
	wantTrue(t, "created timestamps", !created.CreatedAt.IsZero() && !created.UpdatedAt.IsZero())
	hash := storedUser(t, fx.env.store, created.ID).PasswordHash
	wantTrue(t, "stored password hash", hash != "")
	assertNoPasswordMaterial(t, createRes, hash)

	// The initial password was hashed with trust/password.
	newUserToken := fx.loginToken(t, created.Email, "nina-secret")
	wantTrue(t, "login minted token", newUserToken != "")

	listRes := fx.mustRequest(t, http.MethodGet, "/api/users", fx.adminToken, "", http.StatusOK)
	list := decodeUsersResponse(t, listRes)
	wantTrue(t, "list contains created user", len(list.Users) == 5)
	listed, ok := findUserView(list.Users, created.ID)
	wantTrue(t, "created user appears in list", ok)
	assertAdminUserEqual(t, "list", listed, created)
	assertNoPasswordMaterial(t, listRes, hash)

	getRes := fx.mustRequest(t, http.MethodGet, "/api/users/"+created.ID, fx.adminToken, "", http.StatusOK)
	assertAdminUserEqual(t, "get", decodeUserResponse(t, getRes), created)
	assertNoPasswordMaterial(t, getRes, hash)
	fx.mustRequest(t, http.MethodGet, "/api/users/missing-user", fx.adminToken, "", http.StatusNotFound)

	// An empty patch is a no-op that still returns the current user.
	noopRes := fx.mustRequest(t, http.MethodPatch, "/api/users/"+created.ID, fx.adminToken, `{}`, http.StatusOK)
	assertAdminUserEqual(t, "noop patch", decodeUserResponse(t, noopRes), created)

	displayName := "Nina Updated"
	patchRes := fx.mustRequest(t, http.MethodPatch, "/api/users/"+created.ID, fx.adminToken,
		mustJSON(t, UpdateUserRequest{DisplayName: &displayName}), http.StatusOK)
	patched := decodeUserResponse(t, patchRes)
	wantString(t, "patched displayName", patched.DisplayName, displayName)
	wantString(t, "patched role after displayName", patched.Role, "viewer")
	wantInt32(t, "displayName patch keeps authVersion", patched.AuthVersion, created.AuthVersion)
	assertNoPasswordMaterial(t, patchRes, hash)

	role := "auditor"
	patchRes = fx.mustRequest(t, http.MethodPatch, "/api/users/"+created.ID, fx.adminToken,
		mustJSON(t, UpdateUserRequest{Role: &role}), http.StatusOK)
	patched = decodeUserResponse(t, patchRes)
	wantString(t, "patched role", patched.Role, role)
	wantInt32(t, "role patch bumps authVersion", patched.AuthVersion, created.AuthVersion+1)
	assertNoPasswordMaterial(t, patchRes, hash)

	rotatedPassword := "nina-rotated-secret"
	patchRes = fx.mustRequest(t, http.MethodPatch, "/api/users/"+created.ID, fx.adminToken,
		mustJSON(t, UpdateUserRequest{Password: &rotatedPassword}), http.StatusOK)
	patched = decodeUserResponse(t, patchRes)
	wantInt32(t, "password patch bumps authVersion", patched.AuthVersion, created.AuthVersion+2)
	wantTrue(t, "rotated stored hash changed", storedUser(t, fx.env.store, created.ID).PasswordHash != hash)
	assertNoPasswordMaterial(t, patchRes, storedUser(t, fx.env.store, created.ID).PasswordHash)
	fx.expectLoginStatus(t, created.Email, "nina-secret", http.StatusUnauthorized)
	rotatedToken := fx.loginToken(t, created.Email, rotatedPassword)

	// The new auditor role reads users through the RoleSet snapshot.
	fx.mustRequest(t, http.MethodGet, "/api/users", rotatedToken, "", http.StatusOK)

	disabled := string(StatusDisabled)
	patchRes = fx.mustRequest(t, http.MethodPatch, "/api/users/"+created.ID, fx.adminToken,
		mustJSON(t, UpdateUserRequest{Status: &disabled}), http.StatusOK)
	patched = decodeUserResponse(t, patchRes)
	wantString(t, "patched status", patched.Status, disabled)
	wantInt32(t, "status patch bumps authVersion", patched.AuthVersion, created.AuthVersion+3)
	fx.expectLoginStatus(t, created.Email, rotatedPassword, http.StatusUnauthorized)
	fx.mustRequest(t, http.MethodGet, "/api/auth/me", rotatedToken, "", http.StatusForbidden)
	wantString(t, "admin sees disabled status", decodeUserResponse(t, fx.mustRequest(t,
		http.MethodGet, "/api/users/"+created.ID, fx.adminToken, "", http.StatusOK)).Status, disabled)

	active := string(StatusActive)
	patchRes = fx.mustRequest(t, http.MethodPatch, "/api/users/"+created.ID, fx.adminToken,
		mustJSON(t, UpdateUserRequest{Status: &active}), http.StatusOK)
	patched = decodeUserResponse(t, patchRes)
	wantString(t, "re-enabled status", patched.Status, active)
	wantInt32(t, "re-enable bumps authVersion", patched.AuthVersion, created.AuthVersion+4)
	enabledToken := fx.loginToken(t, created.Email, rotatedPassword)

	fx.mustRequest(t, http.MethodPatch, "/api/users/missing-user", fx.adminToken,
		mustJSON(t, UpdateUserRequest{DisplayName: &displayName}), http.StatusNotFound)

	deleteRes := fx.mustRequest(t, http.MethodDelete, "/api/users/"+created.ID, fx.adminToken, "", http.StatusNoContent)
	wantTrue(t, "delete response body empty", len(deleteRes.Body) == 0)
	fx.mustRequest(t, http.MethodGet, "/api/users/"+created.ID, fx.adminToken, "", http.StatusNotFound)
	fx.mustRequest(t, http.MethodDelete, "/api/users/"+created.ID, fx.adminToken, "", http.StatusNotFound)
	fx.mustRequest(t, http.MethodGet, "/api/auth/me", enabledToken, "", http.StatusUnauthorized)
	fx.mustRequest(t, http.MethodGet, "/api/users", fx.adminToken, "", http.StatusOK)
}

func TestAdminUserValidationAndConflicts(t *testing.T) {
	fx := openRBACFixture(t)
	cases := []struct {
		name       string
		method     string
		path       string
		body       string
		wantStatus int
	}{
		{"duplicate email is conflicted", http.MethodPost, "/api/users",
			`{"email":"admin@example.test","password":"pw","role":"viewer"}`, http.StatusConflict},
		{"duplicate email normalizes case and whitespace", http.MethodPost, "/api/users",
			`{"email":"  Admin@Example.Test ","password":"pw","role":"viewer"}`, http.StatusConflict},
		{"unknown role is not found", http.MethodPost, "/api/users",
			`{"email":"fresh@example.test","password":"pw","role":"ghost"}`, http.StatusNotFound},
		{"missing email is unprocessable", http.MethodPost, "/api/users",
			`{"password":"pw","role":"viewer"}`, http.StatusUnprocessableEntity},
		{"missing password is unprocessable", http.MethodPost, "/api/users",
			`{"email":"fresh@example.test","role":"viewer"}`, http.StatusUnprocessableEntity},
		{"missing role is unprocessable", http.MethodPost, "/api/users",
			`{"email":"fresh@example.test","password":"pw"}`, http.StatusUnprocessableEntity},
		{"malformed JSON is bad request", http.MethodPost, "/api/users", `{"email":`, http.StatusBadRequest},
		{"empty email is bad request", http.MethodPost, "/api/users",
			`{"email":" ","password":"pw","role":"viewer"}`, http.StatusBadRequest},
		{"empty password is bad request", http.MethodPost, "/api/users",
			`{"email":"fresh@example.test","password":"","role":"viewer"}`, http.StatusBadRequest},
		{"empty role is bad request", http.MethodPost, "/api/users",
			`{"email":"fresh@example.test","password":"pw","role":" "}`, http.StatusBadRequest},
		{"patch missing user is not found", http.MethodPatch, "/api/users/missing-user",
			`{"displayName":"X"}`, http.StatusNotFound},
		{"patch unknown role is not found", http.MethodPatch, "/api/users/" + fx.viewer.ID,
			`{"role":"ghost"}`, http.StatusNotFound},
		{"patch empty role is bad request", http.MethodPatch, "/api/users/" + fx.viewer.ID,
			`{"role":" "}`, http.StatusBadRequest},
		{"patch invalid status is bad request", http.MethodPatch, "/api/users/" + fx.viewer.ID,
			`{"status":"archived"}`, http.StatusBadRequest},
		{"patch empty password is bad request", http.MethodPatch, "/api/users/" + fx.viewer.ID,
			`{"password":""}`, http.StatusBadRequest},
		{"get missing user is not found", http.MethodGet, "/api/users/missing-user", "", http.StatusNotFound},
		{"delete missing user is not found", http.MethodDelete, "/api/users/missing-user", "", http.StatusNotFound},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			res := fx.request(t, tc.method, tc.path, fx.adminToken, tc.body)
			if got := res.Status; got != tc.wantStatus {
				t.Fatalf("%s %s status = %d, want %d: %s", tc.method, tc.path, got, tc.wantStatus, res.Body)
			}
		})
	}
	viewer := storedUser(t, fx.env.store, fx.viewer.ID)
	wantString(t, "viewer displayName unchanged", viewer.DisplayName, "Vera Viewer")
	wantString(t, "viewer role unchanged", viewer.Role, "viewer")
	wantString(t, "viewer status unchanged", viewer.Status, string(StatusActive))
	accounts, err := fx.env.store.ListUsers(t.Context())
	if err != nil {
		t.Fatalf("ListUsers: %v", err)
	}
	wantTrue(t, "failed creates add no users", len(accounts) == 4)
}

func TestAdminLastActiveAdminGuards(t *testing.T) {
	fx := openRBACFixture(t)
	adminPath := "/api/users/" + fx.admin.ID
	viewerRole := "viewer"
	disabled := string(StatusDisabled)

	fx.mustRequest(t, http.MethodPatch, adminPath, fx.adminToken,
		mustJSON(t, UpdateUserRequest{Role: &viewerRole}), http.StatusConflict)
	fx.mustRequest(t, http.MethodPatch, adminPath, fx.adminToken,
		mustJSON(t, UpdateUserRequest{Status: &disabled}), http.StatusConflict)
	fx.mustRequest(t, http.MethodDelete, adminPath, fx.adminToken, "", http.StatusConflict)

	stillAdmin := decodeUserResponse(t, fx.mustRequest(t, http.MethodGet, adminPath, fx.adminToken, "", http.StatusOK))
	wantString(t, "guarded admin role", stillAdmin.Role, "admin")
	wantString(t, "guarded admin status", stillAdmin.Status, string(StatusActive))

	second := decodeUserResponse(t, fx.mustRequest(t, http.MethodPost, "/api/users", fx.adminToken, mustJSON(t, CreateUserRequest{
		Email: "admin2@example.test", Password: "admin2-secret", DisplayName: "Ada Two", Role: "admin",
	}), http.StatusCreated))
	secondToken := fx.loginToken(t, second.Email, "admin2-secret")

	// With two active admins, demoting the first admin is allowed.
	demoted := decodeUserResponse(t, fx.mustRequest(t, http.MethodPatch, adminPath, secondToken,
		mustJSON(t, UpdateUserRequest{Role: &viewerRole}), http.StatusOK))
	wantString(t, "demoted admin role", demoted.Role, "viewer")

	// The second admin is now the last active admin.
	secondPath := "/api/users/" + second.ID
	fx.mustRequest(t, http.MethodPatch, secondPath, secondToken,
		mustJSON(t, UpdateUserRequest{Role: &viewerRole}), http.StatusConflict)
	fx.mustRequest(t, http.MethodPatch, secondPath, secondToken,
		mustJSON(t, UpdateUserRequest{Status: &disabled}), http.StatusConflict)
	fx.mustRequest(t, http.MethodDelete, secondPath, secondToken, "", http.StatusConflict)

	// Deleting the former admin (now a viewer) is allowed while an admin remains.
	fx.mustRequest(t, http.MethodDelete, adminPath, secondToken, "", http.StatusNoContent)

	third := decodeUserResponse(t, fx.mustRequest(t, http.MethodPost, "/api/users", secondToken, mustJSON(t, CreateUserRequest{
		Email: "admin3@example.test", Password: "admin3-secret", DisplayName: "Ada Three", Role: "admin",
	}), http.StatusCreated))
	thirdToken := fx.loginToken(t, third.Email, "admin3-secret")
	fx.mustRequest(t, http.MethodDelete, secondPath, thirdToken, "", http.StatusNoContent)
	fx.mustRequest(t, http.MethodGet, "/api/auth/me", secondToken, "", http.StatusUnauthorized)

	// The third admin is now the last active admin.
	thirdPath := "/api/users/" + third.ID
	fx.mustRequest(t, http.MethodPatch, thirdPath, thirdToken,
		mustJSON(t, UpdateUserRequest{Role: &viewerRole}), http.StatusConflict)
	fx.mustRequest(t, http.MethodPatch, thirdPath, thirdToken,
		mustJSON(t, UpdateUserRequest{Status: &disabled}), http.StatusConflict)
	fx.mustRequest(t, http.MethodDelete, thirdPath, thirdToken, "", http.StatusConflict)

	accounts, err := fx.env.store.ListUsers(t.Context())
	if err != nil {
		t.Fatalf("ListUsers: %v", err)
	}
	remaining := make([]string, 0, len(accounts))
	for _, account := range accounts {
		remaining = append(remaining, account.Email)
	}
	wantTrue(t, "last admin email remains", slices.Contains(remaining, third.Email))
}
