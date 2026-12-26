package users

import (
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
)

// TestRBACReadOnlyCallersCannotMutate is the roles-first escalation matrix: a
// caller with a read-only or zero-capability role, or the former users:write
// operator, must get 403 from every users/roles mutation, including
// self-service role changes, and nothing may change.
func TestRBACReadOnlyCallersCannotMutate(t *testing.T) {
	fx := openRBACFixture(t)
	store := fx.env.store
	beforeRoles := roleShapes(t, store)
	beforeUsers := []User{fx.admin, fx.viewer, fx.auditor, fx.operator}

	assertReadOnlyWriteMatrix(t, fx)
	assertRolesAndUsersUnchanged(t, store, beforeRoles, beforeUsers)
}

func assertReadOnlyWriteMatrix(t *testing.T, fx *rbacFixture) {
	t.Helper()
	endpoints := []struct {
		name   string
		method string
		path   string
		body   string
	}{
		{"escalate viewer role capabilities", http.MethodPut, "/api/roles/viewer", `{"admin":"admin","capabilities":["series:read","users:read"]}`},
		{"create arbitrary role", http.MethodPut, "/api/roles/caller-made", `{"admin":"admin","capabilities":["*"]}`},
		{"delete a role", http.MethodDelete, "/api/roles/auditor", ""},
		{"create admin user", http.MethodPost, "/api/users", `{"email":"caller-made@example.test","password":"made-secret","role":"admin"}`},
		{"promote admin down", http.MethodPatch, "/api/users/" + fx.admin.ID, `{"role":"viewer"}`},
		{"promote self to admin", http.MethodPatch, "/api/users/" + fx.viewer.ID, `{"role":"admin"}`},
		{"change another display name", http.MethodPatch, "/api/users/" + fx.operator.ID, `{"displayName":"Defaced"}`},
		{"disable another user", http.MethodPatch, "/api/users/" + fx.operator.ID, `{"status":"disabled"}`},
		{"reset another password", http.MethodPatch, "/api/users/" + fx.operator.ID, `{"password":"new-password"}`},
		{"delete another user", http.MethodDelete, "/api/users/" + fx.operator.ID, ""},
		{"delete admin", http.MethodDelete, "/api/users/" + fx.admin.ID, ""},
	}
	callers := []struct {
		name  string
		token string
	}{
		{"viewer with no users scopes", fx.viewerToken},
		{"auditor with users:read only", fx.auditorToken},
		{"operator whose users:write is gone", fx.operatorToken},
	}
	for _, caller := range callers {
		for _, ep := range endpoints {
			t.Run(caller.name+"/"+ep.name, func(t *testing.T) {
				res := fx.request(t, ep.method, ep.path, caller.token, ep.body)
				if got := res.Status; got != http.StatusForbidden {
					t.Fatalf("%s %s status = %d, want 403: %s", ep.method, ep.path, got, res.Body)
				}
				assertChallenge(t, res, false)
				attackAssertNoSecretLeak(t, res, "test-jwt-secret", authTestPassword, fx.admin.PasswordHash, fx.adminToken)
			})
		}
	}
}

func assertRolesAndUsersUnchanged(t *testing.T, store *Store, beforeRoles []roleShape, beforeUsers []User) {
	t.Helper()
	if got := roleShapes(t, store); !slices.Equal(got, beforeRoles) {
		t.Errorf("roles changed after forbidden writes = %v, want %v", got, beforeRoles)
	}
	after, err := store.ListUsers(t.Context())
	if err != nil {
		t.Fatalf("ListUsers: %v", err)
	}
	if len(after) != len(beforeUsers) {
		t.Errorf("user count after forbidden writes = %d, want %d", len(after), len(beforeUsers))
	}
	for _, want := range beforeUsers {
		assertUserUnchanged(t, store, want)
	}
}

func assertUserUnchanged(t *testing.T, store *Store, want User) {
	t.Helper()
	got, err := store.GetUser(t.Context(), want.ID)
	if err != nil {
		t.Fatalf("GetUser(%q): %v", want.ID, err)
	}
	if got.Role != want.Role || got.Status != want.Status || got.DisplayName != want.DisplayName ||
		got.AuthVersion != want.AuthVersion || got.PasswordHash != want.PasswordHash {
		t.Errorf("user %s changed by forbidden writes: got %+v, want %+v", want.Email, got, want)
	}
}

// TestOperatorWithoutCapabilitiesCannotRead pins the former users:write
// operator after the flat capability was dropped: its role grants nothing, so
// every read operations stays 403; only /api/auth/me and
// /api/auth/permissions are bearer-only.
func TestOperatorWithoutCapabilitiesCannotRead(t *testing.T) {
	fx := openRBACFixture(t)
	cases := []struct {
		name       string
		path       string
		wantStatus int
	}{
		{"list roles", "/api/roles", http.StatusForbidden},
		{"list users", "/api/users", http.StatusForbidden},
		{"get another user", "/api/users/" + fx.admin.ID, http.StatusForbidden},
		{"get own admin record", "/api/users/" + fx.operator.ID, http.StatusForbidden},
		{"read series", "/api/series", http.StatusForbidden},
		{"read search", "/api/search?q=test", http.StatusForbidden},
		{"me is bearer-only", "/api/auth/me", http.StatusOK},
		{"permissions is bearer-only", "/api/auth/permissions", http.StatusOK},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			res := fx.request(t, http.MethodGet, tc.path, fx.operatorToken, "")
			if got := res.Status; got != tc.wantStatus {
				t.Fatalf("GET %s status = %d, want %d: %s", tc.path, got, tc.wantStatus, res.Body)
			}
			if tc.wantStatus == http.StatusForbidden {
				assertChallenge(t, res, false)
			}
			attackAssertNoSecretLeak(t, res, "test-jwt-secret", authTestPassword, fx.admin.PasswordHash)
		})
	}
	perms := decodePermissionsResponse(t, fx.request(t, http.MethodGet, "/api/auth/permissions", fx.operatorToken, ""))
	if len(perms.Capabilities) != 0 {
		t.Errorf("operator capabilities = %v, want none", perms.Capabilities)
	}
}

// TestRoleWithoutCapabilitiesDeniedExceptMe registers a zero-capability role in
// the startup snapshot, then checks every admin/read endpoint denies it while
// /api/auth/me (and the bearer-only permissions self-description) still work.
func TestRoleWithoutCapabilitiesDeniedExceptMe(t *testing.T) {
	fx := openRBACFixture(t)
	store := fx.env.store

	created, nocapsToken, server := setupZeroCapabilityRole(t, fx)
	assertZeroCapabilityDeniedRequests(t, fx, created, nocapsToken, server)
	assertZeroCapabilitySelfViews(t, created, nocapsToken, server)
	assertZeroCapabilityStateUnchanged(t, fx, store)
}

func setupZeroCapabilityRole(t *testing.T, fx *rbacFixture) (AdminUserView, string, *httptest.Server) {
	t.Helper()
	fx.mustRequest(t, http.MethodPut, "/api/roles/nocaps", fx.adminToken,
		mustJSON(t, UpsertRoleRequest{Admin: "admin", Capabilities: []string{}}), http.StatusOK)
	created := decodeUserResponse(t, fx.mustRequest(t, http.MethodPost, "/api/users", fx.adminToken,
		mustJSON(t, CreateUserRequest{Email: "nocaps@example.test", Password: "nocaps-secret", Role: "nocaps"}), http.StatusCreated))
	nocapsToken := fx.loginToken(t, created.Email, "nocaps-secret")

	// Rebuild Auth so the new zero-capability role is part of the RoleSet.
	_, server := attackRestartAuth(t, fx.env)
	return created, nocapsToken, server
}

func assertZeroCapabilityDeniedRequests(t *testing.T, fx *rbacFixture, created AdminUserView, nocapsToken string, server *httptest.Server) {
	t.Helper()
	denied := []struct {
		name   string
		method string
		path   string
		body   string
	}{
		{"list roles", http.MethodGet, "/api/roles", ""},
		{"upsert role", http.MethodPut, "/api/roles/nocaps", `{"admin":"admin","capabilities":["users:read"]}`},
		{"delete role", http.MethodDelete, "/api/roles/nocaps", ""},
		{"list users", http.MethodGet, "/api/users", ""},
		{"create user", http.MethodPost, "/api/users", `{"email":"nocaps-made@example.test","password":"pw","role":"admin"}`},
		{"get user", http.MethodGet, "/api/users/" + fx.admin.ID, ""},
		{"patch self role", http.MethodPatch, "/api/users/" + created.ID, `{"role":"admin"}`},
		{"patch other user", http.MethodPatch, "/api/users/" + fx.operator.ID, `{"displayName":"Defaced"}`},
		{"delete other user", http.MethodDelete, "/api/users/" + fx.operator.ID, ""},
		{"read series", http.MethodGet, "/api/series", ""},
	}
	for _, tc := range denied {
		t.Run(tc.name, func(t *testing.T) {
			res := doAuthRequest(t, tc.method, server.URL+tc.path, nocapsToken, tc.body)
			if got := res.Status; got != http.StatusForbidden {
				t.Fatalf("%s %s status = %d, want 403: %s", tc.method, tc.path, got, res.Body)
			}
			assertChallenge(t, res, false)
			attackAssertNoSecretLeak(t, res, "test-jwt-secret", authTestPassword, fx.admin.PasswordHash, nocapsToken)
		})
	}
}

func assertZeroCapabilitySelfViews(t *testing.T, created AdminUserView, nocapsToken string, server *httptest.Server) {
	t.Helper()
	t.Run("me still resolves with zero capabilities", func(t *testing.T) {
		res := doAuthRequest(t, http.MethodGet, server.URL+"/api/auth/me", nocapsToken, "")
		if got := res.Status; got != http.StatusOK {
			t.Fatalf("GET /api/auth/me status = %d, want 200: %s", got, res.Body)
		}
		var body MeResponse
		if err := json.Unmarshal(res.Body, &body); err != nil {
			t.Fatalf("decode me response: %v", err)
		}
		if body.User.ID != created.ID || body.User.Role != "nocaps" {
			t.Errorf("me user = %+v, want id %s role nocaps", body.User, created.ID)
		}
	})
	t.Run("permissions lists zero capabilities and all available scopes", func(t *testing.T) {
		res := doAuthRequest(t, http.MethodGet, server.URL+"/api/auth/permissions", nocapsToken, "")
		if got := res.Status; got != http.StatusOK {
			t.Fatalf("GET /api/auth/permissions status = %d, want 200: %s", got, res.Body)
		}
		perms := decodePermissionsResponse(t, res)
		if perms.Role != "nocaps" {
			t.Errorf("permissions role = %q, want nocaps", perms.Role)
		}
		if len(perms.Capabilities) != 0 {
			t.Errorf("permissions capabilities = %v, want empty", perms.Capabilities)
		}
		if got, want := perms.Available, allGrantedCapabilities(); !slices.Equal(got, want) {
			t.Errorf("permissions available = %v, want %v", got, want)
		}
	})
}

func assertZeroCapabilityStateUnchanged(t *testing.T, fx *rbacFixture, store *Store) {
	t.Helper()
	target, err := store.GetUser(t.Context(), fx.operator.ID)
	if err != nil {
		t.Fatalf("GetUser(operator): %v", err)
	}
	if target.DisplayName != "Ola Operator" {
		t.Errorf("operator displayName = %q, want unchanged", target.DisplayName)
	}
	role, err := store.GetRole(t.Context(), "nocaps")
	if err != nil {
		t.Fatalf("GetRole(nocaps): %v", err)
	}
	if len(role.Capabilities) != 0 {
		t.Errorf("nocaps capabilities = %v, want empty", role.Capabilities)
	}
}

// TestRBACIDORPaths exercises direct object references: users:read is a global
// read grant (by design) while write-only/read-only callers must not be able to
// read or mutate an arbitrary victim. Own-account reads only work via
// /api/auth/me, never via /api/users/{own-id} without users:read.
func TestRBACIDORPaths(t *testing.T) {
	fx := openRBACFixture(t)

	assertIDORRequestsForbidden(t, fx)
	assertIDORStateUnchanged(t, fx)
	assertReadGrantBehavior(t, fx)
}

func assertIDORRequestsForbidden(t *testing.T, fx *rbacFixture) {
	t.Helper()
	denied := []struct {
		name   string
		method string
		path   string
		token  string
		body   string
	}{
		{"viewer reads another user", http.MethodGet, "/api/users/" + fx.admin.ID, fx.viewerToken, ""},
		{"viewer reads own admin record", http.MethodGet, "/api/users/" + fx.viewer.ID, fx.viewerToken, ""},
		{"operator without capabilities reads another user", http.MethodGet, "/api/users/" + fx.viewer.ID, fx.operatorToken, ""},
		{"viewer patches another user's display name", http.MethodPatch, "/api/users/" + fx.operator.ID, fx.viewerToken, `{"displayName":"Defaced"}`},
		{"viewer promotes admin down", http.MethodPatch, "/api/users/" + fx.admin.ID, fx.viewerToken, `{"role":"viewer"}`},
		{"auditor patches another user's role", http.MethodPatch, "/api/users/" + fx.operator.ID, fx.auditorToken, `{"role":"admin"}`},
		{"auditor disables another user", http.MethodPatch, "/api/users/" + fx.operator.ID, fx.auditorToken, `{"status":"disabled"}`},
		{"auditor deletes another user", http.MethodDelete, "/api/users/" + fx.operator.ID, fx.auditorToken, ""},
		{"viewer deletes another user", http.MethodDelete, "/api/users/" + fx.operator.ID, fx.viewerToken, ""},
	}
	for _, tc := range denied {
		t.Run(tc.name, func(t *testing.T) {
			res := fx.request(t, tc.method, tc.path, tc.token, tc.body)
			if got := res.Status; got != http.StatusForbidden {
				t.Fatalf("%s %s status = %d, want 403: %s", tc.method, tc.path, got, res.Body)
			}
			assertChallenge(t, res, false)
			attackAssertNoSecretLeak(t, res, "test-jwt-secret", authTestPassword, fx.admin.PasswordHash, fx.operator.PasswordHash)
		})
	}
}

func assertIDORStateUnchanged(t *testing.T, fx *rbacFixture) {
	t.Helper()
	operator := storedUser(t, fx.env.store, fx.operator.ID)
	if operator.Role != "operator" || operator.Status != string(StatusActive) || operator.DisplayName != "Ola Operator" {
		t.Errorf("operator mutated through forbidden IDOR request: %+v", operator)
	}
}

func assertReadGrantBehavior(t *testing.T, fx *rbacFixture) {
	t.Helper()
	res := fx.mustRequest(t, http.MethodGet, "/api/users/"+fx.admin.ID, fx.auditorToken, "", http.StatusOK)
	got := decodeUserResponse(t, res)
	if got.ID != fx.admin.ID || got.Email != fx.admin.Email || got.Role != "admin" {
		t.Errorf("auditor GET admin = %+v, want admin account", got)
	}
	if !strings.Contains(string(res.Body), `"authVersion"`) {
		t.Errorf("users:read admin view missing authVersion: %s", res.Body)
	}
	attackAssertNoSecretLeak(t, res, fx.admin.PasswordHash, fx.adminToken, "test-jwt-secret")
}

// TestFlatUsersWriteNoLongerEscalates is the regression proof for the
// self-promotion finding: users:write is no longer a management gate, so an
// operator role sitting under admin with no tree authority gets 403 from every
// escalation attempt and nothing changes.
func TestFlatUsersWriteNoLongerEscalates(t *testing.T) {
	t.Run("auditor cannot change its own role", assertAuditorCannotSelfPromote)
	t.Run("operator cannot self-promote", assertOperatorCannotSelfPromote)
	t.Run("operator cannot create a root user", assertOperatorCannotCreateRootAdmin)
	t.Run("operator cannot upsert or delete admin roles", assertOperatorCannotUpsertAdminRole)
	t.Run("operator cannot delete another admin", assertOperatorCannotDeleteOtherAdmin)
}

func assertAuditorCannotSelfPromote(t *testing.T) {
	t.Helper()
	fx := openRBACFixture(t)
	res := fx.request(t, http.MethodPatch, "/api/users/"+fx.auditor.ID, fx.auditorToken, `{"role":"admin"}`)
	if got := res.Status; got != http.StatusForbidden {
		t.Fatalf("auditor self-promote status = %d, want 403: %s", got, res.Body)
	}
	if got := storedUser(t, fx.env.store, fx.auditor.ID).Role; got != "auditor" {
		t.Errorf("auditor role = %q, want auditor", got)
	}
}

func assertOperatorCannotSelfPromote(t *testing.T) {
	t.Helper()
	fx := openRBACFixture(t)
	for _, body := range []string{`{"role":"admin"}`, `{"role":"auditor"}`, `{"status":"disabled"}`} {
		res := fx.request(t, http.MethodPatch, "/api/users/"+fx.operator.ID, fx.operatorToken, body)
		if got := res.Status; got != http.StatusForbidden {
			t.Fatalf("operator PATCH self %s status = %d, want 403: %s", body, got, res.Body)
		}
	}
	operator := storedUser(t, fx.env.store, fx.operator.ID)
	if operator.Role != "operator" || operator.Status != string(StatusActive) {
		t.Errorf("operator after self-mutation attempts = role %q status %q, want operator/active", operator.Role, operator.Status)
	}
}

func assertOperatorCannotCreateRootAdmin(t *testing.T) {
	t.Helper()
	fx := openRBACFixture(t)
	res := fx.request(t, http.MethodPost, "/api/users", fx.operatorToken,
		mustJSON(t, CreateUserRequest{Email: "operator-admin@example.test", Password: "operator-made-secret", Role: "admin"}))
	if got := res.Status; got != http.StatusForbidden {
		t.Fatalf("operator create root user status = %d, want 403: %s", got, res.Body)
	}
	if _, err := fx.env.store.GetUserByEmail(t.Context(), "operator-admin@example.test"); !errors.Is(err, ErrUserNotFound) {
		t.Errorf("operator-created root lookup error = %v, want ErrUserNotFound", err)
	}
}

func assertOperatorCannotUpsertAdminRole(t *testing.T) {
	t.Helper()
	fx := openRBACFixture(t)
	before := roleShapes(t, fx.env.store)
	attempts := []struct {
		method string
		path   string
		body   string
	}{
		{http.MethodPut, "/api/roles/admin", `{"admin":"","capabilities":["users:read"]}`},
		{http.MethodPut, "/api/roles/viewer", `{"admin":"admin","capabilities":["*"]}`},
		{http.MethodPut, "/api/roles/operator", `{"admin":"admin","capabilities":["*"]}`},
		{http.MethodPut, "/api/roles/operator-made", `{"admin":"admin","capabilities":["*"]}`},
		{http.MethodDelete, "/api/roles/viewer", ""},
		{http.MethodDelete, "/api/roles/operator", ""},
	}
	for _, tc := range attempts {
		res := fx.request(t, tc.method, tc.path, fx.operatorToken, tc.body)
		if got := res.Status; got != http.StatusForbidden {
			t.Fatalf("operator %s %s status = %d, want 403: %s", tc.method, tc.path, got, res.Body)
		}
	}
	if got := roleShapes(t, fx.env.store); !slices.Equal(got, before) {
		t.Errorf("roles changed after operator role attempts = %v, want %v", got, before)
	}
}

func assertOperatorCannotDeleteOtherAdmin(t *testing.T) {
	t.Helper()
	fx := openRBACFixture(t)
	res := fx.request(t, http.MethodDelete, "/api/users/"+fx.admin.ID, fx.operatorToken, "")
	if got := res.Status; got != http.StatusForbidden {
		t.Fatalf("operator deleting admin status = %d, want 403: %s", got, res.Body)
	}
	if still := storedUser(t, fx.env.store, fx.admin.ID); still.Role != "admin" || still.Status != string(StatusActive) {
		t.Errorf("admin after operator delete attempt = %+v, want active admin", still)
	}
}
