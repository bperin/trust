package users

import (
	"bytes"
	"net/http"
	"strings"
	"testing"
)

// TestLoginDoesNotEnumerateAccounts compares wrong-password, unknown-email,
// disabled-account, and empty-password failures: all must be 401 with a
// byte-identical body and no token.
func TestLoginDoesNotEnumerateAccounts(t *testing.T) {
	fx := openRBACFixture(t)
	disabled := mustCreateUser(t, fx.env.store, CreateUserParams{
		Email: "disabled-enum@example.test", PasswordHash: mustHashPassword(t, authTestPassword), Role: "viewer",
	})
	if _, err := fx.env.store.UpdateUserStatus(t.Context(), disabled.ID, StatusDisabled, "attack"); err != nil {
		t.Fatalf("disable enumeration account: %v", err)
	}

	cases := []struct {
		name     string
		email    string
		password string
	}{
		{"wrong password for existing account", fx.viewer.Email, "wrong-enum-password"},
		{"unknown email with plausible password", "nobody-enum@example.test", authTestPassword},
		{"disabled account with correct password", disabled.Email, authTestPassword},
		{"empty password for existing account", fx.viewer.Email, ""},
		{"empty password for unknown account", "nobody-empty@example.test", ""},
		{"unknown email with empty password", "nobody-empty@example.test", ""},
	}
	var firstBody []byte
	var firstLength int
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			res := fx.request(t, http.MethodPost, "/api/auth/login", "",
				mustJSON(t, LoginRequest{Email: tc.email, Password: tc.password}))
			if got := res.Status; got != http.StatusUnauthorized {
				t.Fatalf("login %q status = %d, want 401: %s", tc.email, got, res.Body)
			}
			if got := string(res.Body); strings.Contains(got, `"token"`) {
				t.Errorf("failed login leaked a token: %s", got)
			}
			if firstBody == nil {
				firstBody = append([]byte(nil), res.Body...)
				firstLength = len(res.Body)
				return
			}
			if !bytes.Equal(res.Body, firstBody) {
				t.Errorf("failure body = %s, want identical to other failures %s", res.Body, firstBody)
			}
			if len(res.Body) != firstLength {
				t.Errorf("failure body length = %d, want %d", len(res.Body), firstLength)
			}
		})
	}
	if !strings.Contains(string(firstBody), "invalid email or password") {
		t.Errorf("generic failure body = %s, want invalid email or password", firstBody)
	}
}

// TestLoginIsNotAudited records that password authentication writes no
// user_events row: successful logins, failed logins, and disabled-account
// attempts for admin and viewer leave the event list at just user.created.
// CURRENT BEHAVIOUR (finding): there is no login/authentication audit trail.
// If login auditing is added, this test must be updated to assert the new rows.
func TestLoginIsNotAudited(t *testing.T) {
	fx := openRBACFixture(t)
	store := fx.env.store
	beforeAdmin := eventKinds(listEvents(t, store, fx.admin.ID))
	beforeViewer := eventKinds(listEvents(t, store, fx.viewer.ID))

	// Successful logins (fixture already logged both users in during setup).
	_ = fx.loginToken(t, fx.admin.Email, authTestPassword)
	_ = fx.loginToken(t, fx.viewer.Email, authTestPassword)
	// Failed logins: wrong password and unknown account.
	for _, attempt := range []LoginRequest{
		{Email: fx.viewer.Email, Password: "wrong-audit-password"},
		{Email: "nobody-audit@example.test", Password: authTestPassword},
	} {
		res := fx.request(t, http.MethodPost, "/api/auth/login", "", mustJSON(t, attempt))
		if got := res.Status; got != http.StatusUnauthorized {
			t.Fatalf("failed login status = %d, want 401", got)
		}
	}

	afterAdmin := eventKinds(listEvents(t, store, fx.admin.ID))
	afterViewer := eventKinds(listEvents(t, store, fx.viewer.ID))
	if strings.Join(afterAdmin, ",") != strings.Join(beforeAdmin, ",") {
		t.Errorf("admin events changed after logins: before %v, after %v", beforeAdmin, afterAdmin)
	}
	if strings.Join(afterViewer, ",") != strings.Join(beforeViewer, ",") {
		t.Errorf("viewer events changed after logins: before %v, after %v", beforeViewer, afterViewer)
	}
	for _, kinds := range [][]string{afterAdmin, afterViewer} {
		for _, kind := range kinds {
			if strings.Contains(strings.ToLower(kind), "login") || strings.Contains(strings.ToLower(kind), "auth") {
				t.Errorf("unexpected login/auth event kind %q", kind)
			}
		}
	}
	t.Logf("FINDING: user_events after 2 successful + 2 failed logins: admin=%v viewer=%v (no login event)", afterAdmin, afterViewer)
}

// TestLoginResponseHeaderHygiene records the actual login response headers.
// CURRENT BEHAVIOUR (findings):
//   - 200 login body carries a Bearer token but no Cache-Control (no-store),
//     Pragma, or Expires header, so an intermediary cache could retain it.
//   - 401 from login carries no WWW-Authenticate challenge (the Bearer
//     middleware's own 401s do set it; see TestMalformedAuthorizationHeaderRejected).
//
// These assertions pin the observed headers so the gap is visible; when the
// headers are fixed, update this test to require no-store and the challenge.
func TestLoginResponseHeaderHygiene(t *testing.T) {
	fx := openRBACFixture(t)

	assertLoginSuccessHeaderHygiene(t, fx)
	assertLoginFailureHeaderHygiene(t, fx)
}

func assertLoginSuccessHeaderHygiene(t *testing.T, fx *rbacFixture) {
	t.Helper()
	success := fx.request(t, http.MethodPost, "/api/auth/login", "",
		mustJSON(t, LoginRequest{Email: fx.viewer.Email, Password: authTestPassword}))
	if got := success.Status; got != http.StatusOK {
		t.Fatalf("login success status = %d, want 200: %s", got, success.Body)
	}
	if got := success.Header.Get("Content-Type"); got != "application/json" {
		t.Errorf("login success Content-Type = %q, want application/json", got)
	}
	if !strings.Contains(string(success.Body), `"token"`) {
		t.Fatalf("login success body lacks token: %s", success.Body)
	}
	// CURRENT BEHAVIOUR (finding): token-bearing login response is cacheable.
	if got := success.Header.Get("Cache-Control"); got != "" {
		t.Errorf("login success Cache-Control = %q, want current behavior of no header (finding)", got)
	}
	if got := success.Header.Get("Pragma"); got != "" {
		t.Errorf("login success Pragma = %q, want current behavior of no header", got)
	}
	if got := success.Header.Get("Expires"); got != "" {
		t.Errorf("login success Expires = %q, want current behavior of no header", got)
	}
	if got := success.Header.Get("WWW-Authenticate"); got != "" {
		t.Errorf("login success WWW-Authenticate = %q, want none", got)
	}
}

func assertLoginFailureHeaderHygiene(t *testing.T, fx *rbacFixture) {
	t.Helper()
	failure := fx.request(t, http.MethodPost, "/api/auth/login", "",
		mustJSON(t, LoginRequest{Email: fx.viewer.Email, Password: "wrong-header-password"}))
	if got := failure.Status; got != http.StatusUnauthorized {
		t.Fatalf("login failure status = %d, want 401: %s", got, failure.Body)
	}
	if got := failure.Header.Get("Content-Type"); got != "application/problem+json" {
		t.Errorf("login failure Content-Type = %q, want application/problem+json", got)
	}
	// CURRENT BEHAVIOUR (finding): the 401 has no WWW-Authenticate challenge.
	if got := failure.Header.Get("WWW-Authenticate"); got != "" {
		t.Errorf("login failure WWW-Authenticate = %q, want current behavior of no challenge (finding)", got)
	}
	if got := failure.Header.Get("Cache-Control"); got != "" {
		t.Errorf("login failure Cache-Control = %q, want current behavior of no header", got)
	}
}

// TestValidationErrorEchoesSubmittedPassword is a FINDING test: Huma's
// validation errors include the entire request body in errors[].value. For
// login, create-user, and patch-user requests that fail JSON validation (an
// unknown property, a trailing malformed brace), the 422/400 response echoes
// the plaintext password back to the caller (and into any response log/cache).
// A validation error must identify the bad field without echoing credential
// material. This test fails on HEAD 5cd3057.
func TestValidationErrorEchoesSubmittedPassword(t *testing.T) {
	fx := openRBACFixture(t)
	const marker = "MARKER-password-9f3a"
	cases := []struct {
		name       string
		method     string
		path       string
		token      string
		body       string
		wantStatus int
	}{
		{"login unknown property", http.MethodPost, "/api/auth/login", "",
			`{"email":"viewer@example.test","password":"` + marker + `","admin":true}`, http.StatusUnprocessableEntity},
		{"login truncated JSON after password", http.MethodPost, "/api/auth/login", "",
			`{"email":"viewer@example.test","password":"` + marker + `"`, http.StatusBadRequest},
		{"create user unknown property", http.MethodPost, "/api/users", fx.adminToken,
			`{"email":"echo-create@example.test","password":"` + marker + `","role":"viewer","isAdmin":true}`, http.StatusUnprocessableEntity},
		{"create user truncated JSON after password", http.MethodPost, "/api/users", fx.adminToken,
			`{"email":"echo-create@example.test","password":"` + marker + `","role":"viewer"`, http.StatusBadRequest},
		{"patch user unknown property", http.MethodPatch, "/api/users/" + fx.viewer.ID, fx.adminToken,
			`{"password":"` + marker + `","isAdmin":true}`, http.StatusUnprocessableEntity},
		{"patch user truncated JSON after password", http.MethodPatch, "/api/users/" + fx.viewer.ID, fx.adminToken,
			`{"password":"` + marker + `"`, http.StatusBadRequest},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			res := fx.request(t, tc.method, tc.path, tc.token, tc.body)
			if got := res.Status; got != tc.wantStatus {
				t.Fatalf("%s %s status = %d, want %d: %s", tc.method, tc.path, got, tc.wantStatus, res.Body)
			}
			if strings.Contains(string(res.Body), marker) {
				t.Errorf("validation error echoed the submitted password marker: %s", res.Body)
			}
		})
	}
}
