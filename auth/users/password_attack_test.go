package users

import (
	"errors"
	"fmt"
	"net/http"
	"strings"
	"testing"
)

// TestPasswordEdgeCases covers colon/value, whitespace, empty, 72-byte boundary,
// and login with an oversized password. Passwords are not trimmed or split.
func TestPasswordEdgeCases(t *testing.T) {
	fx := openRBACFixture(t)

	createAndLogin := []struct {
		name     string
		email    string
		password string
		rejected []string
	}{
		{"colon and value", "colon-pw@example.test", "p:a:ss", []string{"p", "a:ss", "p:a:ss:", ":p:a:ss"}},
		{"surrounding spaces", "spaced-pw@example.test", "  spaced secret  ", []string{"spaced secret"}},
		{"exactly 72 bytes", "pw72@example.test", strings.Repeat("a", 72), []string{strings.Repeat("a", 71)}},
	}
	for _, tc := range createAndLogin {
		t.Run(tc.name, func(t *testing.T) {
			fx.mustRequest(t, http.MethodPost, "/api/users", fx.adminToken,
				mustJSON(t, CreateUserRequest{Email: tc.email, Password: tc.password, Role: "viewer"}), http.StatusCreated)
			if token := fx.loginToken(t, tc.email, tc.password); token == "" {
				t.Error("exact password did not log in")
			}
			for _, wrong := range tc.rejected {
				res := fx.request(t, http.MethodPost, "/api/auth/login", "",
					mustJSON(t, LoginRequest{Email: tc.email, Password: wrong}))
				if got := res.Status; got != http.StatusUnauthorized {
					t.Errorf("login with variant %q status = %d, want 401: %s", wrong, got, res.Body)
				}
			}
		})
	}

	empty := []struct {
		name   string
		method string
		path   string
		body   string
		want   int
	}{
		{"create empty password", http.MethodPost, "/api/users", `{"email":"empty-pw@example.test","password":"","role":"viewer"}`, http.StatusBadRequest},
		{"patch empty password", http.MethodPatch, "/api/users/" + fx.viewer.ID, `{"password":""}`, http.StatusBadRequest},
		{"login empty password", http.MethodPost, "/api/auth/login", `{"email":"viewer@example.test","password":""}`, http.StatusUnauthorized},
		{"login empty email", http.MethodPost, "/api/auth/login", `{"email":"","password":"correct horse battery staple"}`, http.StatusUnauthorized},
	}
	for _, tc := range empty {
		t.Run(tc.name, func(t *testing.T) {
			res := fx.request(t, tc.method, tc.path, fx.adminToken, tc.body)
			if got := res.Status; got != tc.want {
				t.Fatalf("%s %s status = %d, want %d: %s", tc.method, tc.path, got, tc.want, res.Body)
			}
		})
	}
	if _, err := fx.env.store.GetUserByEmail(t.Context(), "empty-pw@example.test"); !errors.Is(err, ErrUserNotFound) {
		t.Errorf("empty-password create lookup error = %v, want ErrUserNotFound", err)
	}

	// A long password at LOGIN must simply fail credentials (401), not 5xx.
	t.Run("login with 73-byte password is 401", func(t *testing.T) {
		res := fx.request(t, http.MethodPost, "/api/auth/login", "",
			mustJSON(t, LoginRequest{Email: fx.viewer.Email, Password: strings.Repeat("a", 73)}))
		if got := res.Status; got != http.StatusUnauthorized {
			t.Fatalf("long-password login status = %d, want 401: %s", got, res.Body)
		}
	})
}

// TestOversizedPasswordIsRejectedAsClientError is a FINDING test: a password
// longer than bcrypt's 72-byte limit reaches trust/password.Hash, which returns
// ErrInvalidPassword; rbacError does not map that sentinel, so both POST
// /api/users and PATCH /api/users/{id} currently answer 500 "admin operation
// failed" and log an internal error. The correct contract is a 4xx validation
// error (matching the empty-password 400 path). This test fails on HEAD 5cd3057.
func TestOversizedPasswordIsRejectedAsClientError(t *testing.T) {
	fx := openRBACFixture(t)
	passwords := []struct {
		name  string
		value string
	}{
		{"73 ASCII bytes", strings.Repeat("a", 73)},
		{"100-byte multibyte password", strings.Repeat("\u00e9", 50)},
	}
	for i, pw := range passwords {
		t.Run("create user/"+pw.name, func(t *testing.T) {
			res := fx.request(t, http.MethodPost, "/api/users", fx.adminToken,
				mustJSON(t, CreateUserRequest{Email: fmt.Sprintf("long-pw-%d@example.test", i), Password: pw.value, Role: "viewer"}))
			if got := res.Status; got != http.StatusBadRequest {
				t.Fatalf("POST /api/users with %s password status = %d, want 400: %s", pw.name, got, res.Body)
			}
		})
		t.Run("patch user/"+pw.name, func(t *testing.T) {
			res := fx.request(t, http.MethodPatch, "/api/users/"+fx.viewer.ID, fx.adminToken,
				mustJSON(t, UpdateUserRequest{Password: attackPtr(pw.value)}))
			if got := res.Status; got != http.StatusBadRequest {
				t.Fatalf("PATCH /api/users/{id} with %s password status = %d, want 400: %s", pw.name, got, res.Body)
			}
		})
	}
}

// TestLongPasswordSuffixIsRejectedAtLogin is a FINDING test for bcrypt
// truncation at the login boundary. trust/password.Hash rejects creating a
// password longer than 72 bytes, but trust/password.Verify delegates to
// bcrypt.CompareHashAndPassword, which silently truncates the candidate to 72
// bytes. A user who chose an exactly-72-byte password can therefore log in with
// that 72-byte prefix plus ANY suffix (73, 80, 200 bytes tested here). The login
// endpoint should reject candidates longer than the 72-byte limit rather than
// accept a truncated match. This test fails on HEAD 5cd3057.
func TestLongPasswordSuffixIsRejectedAtLogin(t *testing.T) {
	fx := openRBACFixture(t)
	boundary := strings.Repeat("a", 72)
	fx.mustRequest(t, http.MethodPost, "/api/users", fx.adminToken,
		mustJSON(t, CreateUserRequest{Email: "long-suffix@example.test", Password: boundary, Role: "viewer"}), http.StatusCreated)
	// Sanity: the exact 72-byte password is valid.
	if got := fx.request(t, http.MethodPost, "/api/auth/login", "",
		mustJSON(t, LoginRequest{Email: "long-suffix@example.test", Password: boundary})).Status; got != http.StatusOK {
		t.Fatalf("exact 72-byte password login status = %d, want 200", got)
	}
	suffixes := []string{"x", "extra-suffix", strings.Repeat("z", 128)}
	for i, suffix := range suffixes {
		t.Run(fmt.Sprintf("suffix %d (%d extra bytes)", i, len(suffix)), func(t *testing.T) {
			res := fx.request(t, http.MethodPost, "/api/auth/login", "",
				mustJSON(t, LoginRequest{Email: "long-suffix@example.test", Password: boundary + suffix}))
			if got := res.Status; got != http.StatusUnauthorized {
				t.Fatalf("login with 72-byte password + %d-byte suffix status = %d, want 401 (bcrypt truncation finding)", len(suffix), got)
			}
		})
	}
}
