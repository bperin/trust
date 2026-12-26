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

// TestLoginSuccessIsAudited checks that a successful password login appends an
// auth.login row carrying the normalized email and no credential material.
func TestLoginSuccessIsAudited(t *testing.T) {
	fx := openRBACFixture(t)
	_ = fx.loginToken(t, fx.viewer.Email, authTestPassword)

	events := listEvents(t, fx.env.store, fx.viewer.ID)
	if len(events) == 0 {
		t.Fatal("viewer has no user_events rows after login")
	}
	last := events[len(events)-1]
	assertEvent(t, last, EventLoginSucceeded, fx.viewer.ID, `{"email":"viewer@example.test"}`)
	if strings.Contains(string(last.Detail), authTestPassword) {
		t.Errorf("login success detail contains the password: %s", last.Detail)
	}
}

// TestLoginFailureAuditReasons checks each failure path appends auth.login_failed with its reason.
func TestLoginFailureAuditReasons(t *testing.T) {
	fx := openRBACFixture(t)
	store := fx.env.store
	ctx := t.Context()
	disabled := mustCreateUser(t, store, CreateUserParams{
		Email: "disabled-audit@example.test", PasswordHash: mustHashPassword(t, "disabled-audit-password"), Role: "viewer",
	})
	if _, err := store.UpdateUserStatus(ctx, disabled.ID, StatusDisabled, "test"); err != nil {
		t.Fatalf("disable audit account: %v", err)
	}
	locked := mustCreateUser(t, store, CreateUserParams{
		Email: "locked-audit@example.test", PasswordHash: mustHashPassword(t, authTestPassword), Role: "viewer",
	})
	for i := 0; i < loginMaxFailures; i++ {
		res := fx.request(t, http.MethodPost, "/api/auth/login", "",
			mustJSON(t, LoginRequest{Email: locked.Email, Password: "wrong-lockout-password"}))
		if got := res.Status; got != http.StatusUnauthorized {
			t.Fatalf("lockout setup failure %d status = %d, want 401: %s", i+1, got, res.Body)
		}
	}

	cases := []struct {
		name       string
		attempt    LoginRequest
		userID     string
		wantStatus int
		wantActor  string
		wantDetail string
	}{
		{
			name: "bad_password", attempt: LoginRequest{Email: fx.viewer.Email, Password: "wrong-audit-password"},
			userID: fx.viewer.ID, wantStatus: http.StatusUnauthorized,
			wantActor: fx.viewer.ID, wantDetail: `{"reason":"bad_password"}`,
		},
		{
			name: "unknown_email", attempt: LoginRequest{Email: "  Nobody-Audit@Example.Test ", Password: authTestPassword},
			userID: "nobody-audit@example.test", wantStatus: http.StatusUnauthorized,
			wantActor: "nobody-audit@example.test", wantDetail: `{"reason":"unknown_email"}`,
		},
		{
			name: "disabled", attempt: LoginRequest{Email: disabled.Email, Password: "disabled-audit-password"},
			userID: disabled.ID, wantStatus: http.StatusUnauthorized,
			wantActor: disabled.ID, wantDetail: `{"reason":"disabled"}`,
		},
		{
			name: "locked", attempt: LoginRequest{Email: locked.Email, Password: authTestPassword},
			userID: locked.ID, wantStatus: http.StatusTooManyRequests,
			wantActor: locked.ID, wantDetail: `{"reason":"locked"}`,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			res := fx.request(t, http.MethodPost, "/api/auth/login", "", mustJSON(t, tc.attempt))
			if got := res.Status; got != tc.wantStatus {
				t.Fatalf("login status = %d, want %d: %s", got, tc.wantStatus, res.Body)
			}
			events := listEvents(t, store, tc.userID)
			if len(events) == 0 {
				t.Fatalf("no audit rows for %q", tc.userID)
			}
			assertEvent(t, events[len(events)-1], EventLoginFailed, tc.wantActor, tc.wantDetail)
		})
	}
}

// TestLoginAuditDoesNotRecordSecrets checks no user_events detail carries a password, dummy password, or token.
func TestLoginAuditDoesNotRecordSecrets(t *testing.T) {
	fx := openRBACFixture(t)
	const marker = "MARKER-login-secret-9f3a"
	active := mustCreateUser(t, fx.env.store, CreateUserParams{
		Email: "marker-active@example.test", PasswordHash: mustHashPassword(t, marker), Role: "viewer",
	})
	disabled := mustCreateUser(t, fx.env.store, CreateUserParams{
		Email: "marker-disabled@example.test", PasswordHash: mustHashPassword(t, marker), Role: "viewer",
	})
	if _, err := fx.env.store.UpdateUserStatus(t.Context(), disabled.ID, StatusDisabled, "test"); err != nil {
		t.Fatalf("disable marker account: %v", err)
	}
	attempts := []LoginRequest{
		{Email: fx.viewer.Email, Password: marker},
		{Email: "marker-unknown@example.test", Password: marker},
		{Email: disabled.Email, Password: marker},
	}
	for _, attempt := range attempts {
		res := fx.request(t, http.MethodPost, "/api/auth/login", "", mustJSON(t, attempt))
		if got := res.Status; got != http.StatusUnauthorized {
			t.Fatalf("marker login for %q status = %d, want 401: %s", attempt.Email, got, res.Body)
		}
	}
	token := fx.loginToken(t, active.Email, marker)
	for _, secret := range []string{marker, token, loginDummyPassword} {
		var leaks int
		if err := fx.env.pool.QueryRow(t.Context(),
			`SELECT count(*) FROM user_events WHERE detail::text LIKE '%' || $1 || '%'`, secret).Scan(&leaks); err != nil {
			t.Fatalf("scan user_events for secret leak: %v", err)
		}
		if leaks != 0 {
			t.Errorf("%d user_events detail rows contain credential material", leaks)
		}
	}
}

// TestLoginResponseHeaderHygiene checks no-store on login responses and the Bearer challenge on 401.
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
	if got := success.Header.Get("Cache-Control"); got != "no-store" {
		t.Errorf("login success Cache-Control = %q, want no-store", got)
	}
	if got := success.Header.Get("Pragma"); got != "no-cache" {
		t.Errorf("login success Pragma = %q, want no-cache", got)
	}
	if got := success.Header.Get("Expires"); got != "" {
		t.Errorf("login success Expires = %q, want none", got)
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
	if got := failure.Header.Get("WWW-Authenticate"); got != "Bearer" {
		t.Errorf("login failure WWW-Authenticate = %q, want Bearer", got)
	}
	if got := failure.Header.Get("Cache-Control"); got != "no-store" {
		t.Errorf("login failure Cache-Control = %q, want no-store", got)
	}
	if got := failure.Header.Get("Pragma"); got != "no-cache" {
		t.Errorf("login failure Pragma = %q, want no-cache", got)
	}
}

// TestAuthReadResponseHeaderHygiene checks that the authenticated reads of the
// caller's own identity and capabilities are not cacheable.
func TestAuthReadResponseHeaderHygiene(t *testing.T) {
	fx := openRBACFixture(t)
	cases := []struct {
		name  string
		path  string
		token string
	}{
		{"me", "/api/auth/me", fx.viewerToken},
		{"permissions", "/api/auth/permissions", fx.viewerToken},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			res := fx.request(t, http.MethodGet, tc.path, tc.token, "")
			if got := res.Status; got != http.StatusOK {
				t.Fatalf("GET %s status = %d, want 200: %s", tc.path, got, res.Body)
			}
			if got := res.Header.Get("Cache-Control"); got != "no-store" {
				t.Errorf("GET %s Cache-Control = %q, want no-store", tc.path, got)
			}
			if got := res.Header.Get("Pragma"); got != "no-cache" {
				t.Errorf("GET %s Pragma = %q, want no-cache", tc.path, got)
			}
		})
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
