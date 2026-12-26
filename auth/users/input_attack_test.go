package users

import (
	"errors"
	"net/http"
	"net/url"
	"strings"
	"testing"
)

// TestEmailNormalizationAndUniqueness pins case-insensitive email identity:
// create/login trim surrounding whitespace and lowercase, and a case-variant
// duplicate is rejected as 409 without creating a second account.
func TestEmailNormalizationAndUniqueness(t *testing.T) {
	fx := openRBACFixture(t)
	store := fx.env.store

	created := decodeUserResponse(t, fx.mustRequest(t, http.MethodPost, "/api/users", fx.adminToken,
		mustJSON(t, CreateUserRequest{Email: "  CaseUser@Example.Test  ", Password: "case-secret", Role: "viewer"}), http.StatusCreated))
	if got := created.Email; got != "caseuser@example.test" {
		t.Fatalf("created email = %q, want caseuser@example.test", got)
	}

	duplicates := []string{
		"CASEUSER@EXAMPLE.TEST",
		"  caseuser@Example.Test  ",
		"CaseUser@example.test",
	}
	for _, email := range duplicates {
		t.Run("duplicate "+email, func(t *testing.T) {
			res := fx.request(t, http.MethodPost, "/api/users", fx.adminToken,
				mustJSON(t, CreateUserRequest{Email: email, Password: "other-secret", Role: "viewer"}))
			if got := res.Status; got != http.StatusConflict {
				t.Fatalf("duplicate create status = %d, want 409: %s", got, res.Body)
			}
			attackAssertNoSecretLeak(t, res, "test-jwt-secret", "case-secret", "other-secret")
		})
	}
	users, err := store.ListUsers(t.Context())
	if err != nil {
		t.Fatalf("ListUsers: %v", err)
	}
	if len(users) != 5 {
		t.Errorf("user count after duplicate attempts = %d, want 5", len(users))
	}

	logins := []struct {
		name  string
		email string
	}{
		{"lowercase email", "caseuser@example.test"},
		{"mixed-case email", "CaseUser@Example.Test"},
		{"uppercase email", "CASEUSER@EXAMPLE.TEST"},
		{"surrounding whitespace", "  CaseUser@Example.Test  "},
	}
	for _, tc := range logins {
		t.Run("login "+tc.name, func(t *testing.T) {
			token := fx.loginToken(t, tc.email, "case-secret")
			me := fx.mustRequest(t, http.MethodGet, "/api/auth/me", token, "", http.StatusOK)
			if got := decodeMeUser(t, me).Email; got != "caseuser@example.test" {
				t.Errorf("logged-in email = %q, want normalized caseuser@example.test", got)
			}
		})
	}
	t.Run("wrong password on normalized email", func(t *testing.T) {
		res := fx.request(t, http.MethodPost, "/api/auth/login", "",
			mustJSON(t, LoginRequest{Email: "CASEUSER@EXAMPLE.TEST", Password: "wrong-secret"}))
		if got := res.Status; got != http.StatusUnauthorized {
			t.Fatalf("login wrong password status = %d, want 401: %s", got, res.Body)
		}
	})
}

// TestSQLLikePayloadsAreInert sends quote/stacking payloads through login
// email/password, role names, and user emails. The store uses parameterized
// queries, so payloads must be treated as literal data: 401/404/created rows,
// never 500 and never an auth bypass or dropped table.
func TestSQLLikePayloadsAreInert(t *testing.T) {
	fx := openRBACFixture(t)
	store := fx.env.store

	assertSQLLikeLoginPayloads(t, fx)
	assertSQLLikeRoleWrites(t, fx, store)
	assertSQLLikeEmailAccount(t, fx)
	assertSQLPayloadsLeftDataIntact(t, fx, store)
}

func assertSQLLikeLoginPayloads(t *testing.T, fx *rbacFixture) {
	t.Helper()
	loginPayloads := []struct {
		name  string
		email string
	}{
		{"tautology email", "' OR 1=1 --"},
		{"tautology after known email", "admin@example.test' --"},
		{"stacked drop in email", "'; DROP TABLE users; --"},
		{"comment email", "admin@example.test' OR 1=1 --"},
	}
	for _, tc := range loginPayloads {
		t.Run("login "+tc.name, func(t *testing.T) {
			res := fx.request(t, http.MethodPost, "/api/auth/login", "",
				mustJSON(t, LoginRequest{Email: tc.email, Password: "' OR '1'='1"}))
			if got := res.Status; got != http.StatusUnauthorized {
				t.Fatalf("SQL-ish login status = %d, want 401: %s", got, res.Body)
			}
			if strings.Contains(string(res.Body), "token") {
				t.Errorf("SQL-ish login body looks like a token: %s", res.Body)
			}
		})
	}
}

func assertSQLLikeRoleWrites(t *testing.T, fx *rbacFixture, store *Store) {
	t.Helper()
	// SQL-ish role names are stored literally and do not modify existing roles.
	beforeAdmin, err := store.GetRole(t.Context(), "admin")
	if err != nil {
		t.Fatalf("GetRole(admin): %v", err)
	}
	rolePayloads := []string{"' OR 1=1 --", "'; DROP TABLE users; --"}
	for _, name := range rolePayloads {
		t.Run("role name "+name, func(t *testing.T) {
			res := fx.mustRequest(t, http.MethodPut, "/api/roles/"+url.PathEscape(name), fx.adminToken,
				`{"admin":"admin","capabilities":[]}`, http.StatusOK)
			role := decodeRoleResponse(t, res)
			if role.Name != name {
				t.Errorf("stored role name = %q, want literal %q", role.Name, name)
			}
			if len(role.Capabilities) != 0 {
				t.Errorf("SQL-ish role capabilities = %v, want empty", role.Capabilities)
			}
		})
	}
	afterAdmin, err := store.GetRole(t.Context(), "admin")
	if err != nil {
		t.Fatalf("GetRole(admin) after payloads: %v", err)
	}
	if got, want := afterAdmin.Capabilities, beforeAdmin.Capabilities; !equalCapabilities(got, want) {
		t.Errorf("admin capabilities after SQL-ish role writes = %v, want %v", got, want)
	}
}

func assertSQLLikeEmailAccount(t *testing.T, fx *rbacFixture) {
	t.Helper()
	// SQL-ish email is data: accepted and normalized, then usable for a normal
	// login, without granting anything to unauth'd payload requests.
	sqlEmail := "x' OR 1=1 --@example.test"
	created := decodeUserResponse(t, fx.mustRequest(t, http.MethodPost, "/api/users", fx.adminToken,
		mustJSON(t, CreateUserRequest{Email: sqlEmail, Password: "sql-user-secret", Role: "viewer"}), http.StatusCreated))
	if got, want := created.Email, "x' or 1=1 --@example.test"; got != want {
		t.Errorf("SQL-ish email = %q, want lowercased literal %q", got, want)
	}
	if token := fx.loginToken(t, created.Email, "sql-user-secret"); token == "" {
		t.Error("SQL-ish email account could not log in")
	}
	if got := fx.request(t, http.MethodGet, "/api/users/"+url.PathEscape("' OR 1=1 --"), fx.adminToken, "").Status; got != http.StatusNotFound {
		t.Errorf("GET /api/users/SQL-payload status = %d, want 404", got)
	}
	if got := fx.request(t, http.MethodPatch, "/api/users/"+url.PathEscape("' OR 1=1 --"), fx.adminToken, `{"role":"admin"}`).Status; got != http.StatusNotFound {
		t.Errorf("PATCH /api/users/SQL-payload status = %d, want 404", got)
	}
}

func assertSQLPayloadsLeftDataIntact(t *testing.T, fx *rbacFixture, store *Store) {
	t.Helper()
	// The tables and the original admin account survived every payload.
	users, err := store.ListUsers(t.Context())
	if err != nil {
		t.Fatalf("ListUsers after SQL-ish payloads: %v", err)
	}
	if len(users) != 5 {
		t.Errorf("user count after SQL-ish payloads = %d, want 5", len(users))
	}
	if got := fx.request(t, http.MethodGet, "/api/users", fx.adminToken, "").Status; got != http.StatusOK {
		t.Errorf("admin GET /api/users after payloads status = %d, want 200", got)
	}
	if got := fx.request(t, http.MethodGet, "/api/series", fx.viewerToken, "").Status; got != http.StatusOK {
		t.Errorf("viewer GET /api/series after payloads status = %d, want 200", got)
	}
	if got := fx.request(t, http.MethodGet, "/api/users", fx.viewerToken, "").Status; got != http.StatusForbidden {
		t.Errorf("viewer GET /api/users after payloads status = %d, want 403", got)
	}
}

func equalCapabilities(got, want []string) bool {
	if len(got) != len(want) {
		return false
	}
	for i := range got {
		if got[i] != want[i] {
			return false
		}
	}
	return true
}

// TestPathTraversalAndEncodedSlashTargets records how URL-encoded slashes in
// role names and user ids are routed. Go's ServeMux decodes %2F before Huma
// matches {name}, so a role literally named "a/b" or "../admin" can be created
// and deleted; those are new literal rows, NOT traversal into the root role.
// User ids with encoded slashes resolve as not-found. Nothing may 5xx or
// overwrite the admin role.
func TestPathTraversalAndEncodedSlashTargets(t *testing.T) {
	fx := openRBACFixture(t)
	store := fx.env.store
	beforeAdmin, err := store.GetRole(t.Context(), "admin")
	if err != nil {
		t.Fatalf("GetRole(admin): %v", err)
	}
	roleCases := []encodedSlashRoleCase{
		{"encoded slash role", "/api/roles/a%2Fb", http.StatusOK, "a/b"},
		{"encoded dotdot slash role", "/api/roles/..%2Fadmin", http.StatusOK, "../admin"},
		{"double-encoded traversal role", "/api/roles/%252e%252e%252fadmin", http.StatusOK, "%2e%2e%2fadmin"},
	}
	createdRoles := runEncodedSlashRoleWrites(t, fx, roleCases)
	assertEncodedWritesPreservedRoot(t, fx, beforeAdmin)
	deleteEncodedSlashRoles(t, fx, roleCases, createdRoles)
	assertEncodedUserIDTargetsNotFound(t, fx)
}

type encodedSlashRoleCase struct {
	name       string
	path       string
	wantStatus int
	wantName   string
}

func runEncodedSlashRoleWrites(t *testing.T, fx *rbacFixture, roleCases []encodedSlashRoleCase) []string {
	t.Helper()
	createdRoles := make([]string, 0, len(roleCases))
	for _, tc := range roleCases {
		t.Run(tc.name, func(t *testing.T) {
			res := fx.request(t, http.MethodPut, tc.path, fx.adminToken, `{"admin":"admin","capabilities":[]}`)
			if got := res.Status; got != tc.wantStatus {
				t.Fatalf("PUT %s status = %d, want %d: %s", tc.path, got, tc.wantStatus, res.Body)
			}
			role := decodeRoleResponse(t, res)
			if role.Name != tc.wantName {
				t.Errorf("PUT %s stored role name = %q, want literal %q", tc.path, role.Name, tc.wantName)
			}
			createdRoles = append(createdRoles, tc.wantName)
		})
	}
	return createdRoles
}

func assertEncodedWritesPreservedRoot(t *testing.T, fx *rbacFixture, beforeAdmin Role) {
	t.Helper()
	store := fx.env.store
	// Traversal did not overwrite the root role or create a second root.
	afterAdmin, err := store.GetRole(t.Context(), "admin")
	if err != nil {
		t.Fatalf("GetRole(admin) after encoded writes: %v", err)
	}
	if afterAdmin.Admin != "" {
		t.Errorf("root admin parent = %q, want empty", afterAdmin.Admin)
	}
	if got, want := afterAdmin.Capabilities, beforeAdmin.Capabilities; !equalCapabilities(got, want) {
		t.Errorf("admin capabilities after traversal attempts = %v, want %v", got, want)
	}
	roles, err := store.ListRoles(t.Context())
	if err != nil {
		t.Fatalf("ListRoles: %v", err)
	}
	roots := 0
	for _, role := range roles {
		if role.Admin == "" {
			roots++
		}
	}
	if roots != 1 {
		t.Errorf("root roles after traversal attempts = %d, want 1", roots)
	}
}

func deleteEncodedSlashRoles(t *testing.T, fx *rbacFixture, roleCases []encodedSlashRoleCase, createdRoles []string) {
	t.Helper()
	store := fx.env.store
	// Clean up the literal slash-named roles through the same encoded path.
	for i, tc := range roleCases {
		t.Run("delete "+tc.name, func(t *testing.T) {
			res := fx.request(t, http.MethodDelete, tc.path, fx.adminToken, "")
			if got := res.Status; got != http.StatusNoContent {
				t.Fatalf("DELETE %s status = %d, want 204: %s", tc.path, got, res.Body)
			}
			if _, err := store.GetRole(t.Context(), createdRoles[i]); !errors.Is(err, ErrRoleNotFound) {
				t.Errorf("GetRole(%q) after delete error = %v, want ErrRoleNotFound", createdRoles[i], err)
			}
		})
	}
}

func assertEncodedUserIDTargetsNotFound(t *testing.T, fx *rbacFixture) {
	t.Helper()
	// User ids are never resolved as paths or SQL; encoded payloads are 404.
	userIDCases := []string{"a%2Fb", "..%2Fadmin", "%27%20OR%201%3D1%20--", "%252e%252e%252fadmin"}
	for _, id := range userIDCases {
		t.Run("user id "+id, func(t *testing.T) {
			res := fx.request(t, http.MethodGet, "/api/users/"+id, fx.adminToken, "")
			if got := res.Status; got != http.StatusNotFound {
				t.Fatalf("GET /api/users/%s status = %d, want 404: %s", id, got, res.Body)
			}
			attackAssertNoSecretLeak(t, res, "test-jwt-secret", authTestPassword, fx.admin.PasswordHash)
		})
	}
	if got := fx.request(t, http.MethodGet, "/api/users", fx.adminToken, "").Status; got != http.StatusOK {
		t.Errorf("admin GET /api/users after traversal attempts status = %d, want 200", got)
	}
}

// TestMalformedOversizedAndUnknownJSONBody asserts every malformed/oversized
// JSON body is rejected with a 4xx (never 5xx, never a partial write).
// Unknown JSON properties are NOT ignored: Huma rejects them with 422
// ("unexpected property"), which is recorded here as the actual behavior.
func TestMalformedOversizedAndUnknownJSONBody(t *testing.T) {
	fx := openRBACFixture(t)
	store := fx.env.store
	beforeUsers := len(listUserIDs(t, store))
	beforeRoles := len(roleShapes(t, store))

	assertMalformedJSONRejected(t, fx)
	assertOversizedJSONRejected(t, fx)
	assertNoMalformedBodyWrites(t, fx, store, beforeUsers, beforeRoles)
}

func assertMalformedJSONRejected(t *testing.T, fx *rbacFixture) {
	t.Helper()
	cases := []struct {
		name       string
		method     string
		path       string
		token      string
		body       string
		wantStatus int
	}{
		{"login malformed JSON", http.MethodPost, "/api/auth/login", "", `{"email":`, http.StatusBadRequest},
		{"login empty body", http.MethodPost, "/api/auth/login", "", "", http.StatusBadRequest},
		{"login wrong field type", http.MethodPost, "/api/auth/login", "", `{"email":"viewer@example.test","password":123}`, http.StatusUnprocessableEntity},
		{"login unknown field rejected", http.MethodPost, "/api/auth/login", "", `{"email":"viewer@example.test","password":"unknown-field-password","admin":true}`, http.StatusUnprocessableEntity},
		{"create user malformed JSON", http.MethodPost, "/api/users", fx.adminToken, `{"email":`, http.StatusBadRequest},
		{"create user empty body", http.MethodPost, "/api/users", fx.adminToken, "", http.StatusBadRequest},
		{"create user array body", http.MethodPost, "/api/users", fx.adminToken, `[]`, http.StatusUnprocessableEntity},
		{"create user null body", http.MethodPost, "/api/users", fx.adminToken, `null`, http.StatusUnprocessableEntity},
		{"create user string body", http.MethodPost, "/api/users", fx.adminToken, `"x"`, http.StatusUnprocessableEntity},
		{"create user unknown field rejected", http.MethodPost, "/api/users", fx.adminToken,
			`{"email":"unknown-field@example.test","password":"pw","role":"viewer","isAdmin":true}`, http.StatusUnprocessableEntity},
		{"patch user malformed JSON", http.MethodPatch, "/api/users/" + fx.viewer.ID, fx.adminToken, `{"displayName":`, http.StatusBadRequest},
		{"patch user empty body", http.MethodPatch, "/api/users/" + fx.viewer.ID, fx.adminToken, "", http.StatusBadRequest},
		{"patch user array body", http.MethodPatch, "/api/users/" + fx.viewer.ID, fx.adminToken, `[]`, http.StatusUnprocessableEntity},
		{"patch user unknown field rejected", http.MethodPatch, "/api/users/" + fx.viewer.ID, fx.adminToken,
			`{"displayName":"X","isAdmin":true}`, http.StatusUnprocessableEntity},
		{"upsert role malformed JSON", http.MethodPut, "/api/roles/bad-json", fx.adminToken, `{"admin":`, http.StatusBadRequest},
		{"upsert role empty body", http.MethodPut, "/api/roles/bad-empty", fx.adminToken, "", http.StatusBadRequest},
		{"upsert role array body", http.MethodPut, "/api/roles/bad-array", fx.adminToken, `[]`, http.StatusUnprocessableEntity},
		{"upsert role unknown field rejected", http.MethodPut, "/api/roles/bad-field", fx.adminToken,
			`{"admin":"admin","capabilities":[],"isRoot":true}`, http.StatusUnprocessableEntity},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			res := fx.request(t, tc.method, tc.path, tc.token, tc.body)
			if got := res.Status; got != tc.wantStatus {
				t.Fatalf("%s %s status = %d, want %d: %s", tc.method, tc.path, got, tc.wantStatus, res.Body)
			}
			if res.Status >= http.StatusInternalServerError {
				t.Errorf("malformed input produced a 5xx: %d", res.Status)
			}
			attackAssertNoSecretLeak(t, res, "test-jwt-secret", authTestPassword, fx.admin.PasswordHash, fx.adminToken)
		})
	}
}

func assertOversizedJSONRejected(t *testing.T, fx *rbacFixture) {
	t.Helper()
	// Bodies over Huma's 1 MiB limit are rejected as 413, not 5xx.
	oversized := []struct {
		name   string
		method string
		path   string
		token  string
	}{
		{"login oversized body", http.MethodPost, "/api/auth/login", ""},
		{"create user oversized body", http.MethodPost, "/api/users", fx.adminToken},
		{"patch user oversized body", http.MethodPatch, "/api/users/" + fx.viewer.ID, fx.adminToken},
		{"upsert role oversized body", http.MethodPut, "/api/roles/oversized", fx.adminToken},
	}
	for _, tc := range oversized {
		t.Run(tc.name, func(t *testing.T) {
			body := `{"junk":"` + strings.Repeat("a", 1<<20+64) + `"}`
			res := fx.request(t, tc.method, tc.path, tc.token, body)
			if got := res.Status; got != http.StatusRequestEntityTooLarge {
				t.Fatalf("%s %s oversized status = %d, want 413: %.200s", tc.method, tc.path, got, res.Body)
			}
			attackAssertNoSecretLeak(t, res, "test-jwt-secret", authTestPassword, fx.admin.PasswordHash)
		})
	}
}

func assertNoMalformedBodyWrites(t *testing.T, fx *rbacFixture, store *Store, beforeUsers, beforeRoles int) {
	t.Helper()
	// No rejected body created a user/role or changed the viewer.
	if got := len(listUserIDs(t, store)); got != beforeUsers {
		t.Errorf("user count after malformed bodies = %d, want %d", got, beforeUsers)
	}
	if got := len(roleShapes(t, store)); got != beforeRoles {
		t.Errorf("role count after malformed bodies = %d, want %d", got, beforeRoles)
	}
	viewer := storedUser(t, store, fx.viewer.ID)
	if viewer.DisplayName != "Vera Viewer" || viewer.Role != "viewer" || viewer.Status != string(StatusActive) {
		t.Errorf("viewer changed by malformed bodies: %+v", viewer)
	}
}
