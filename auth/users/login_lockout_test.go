package users

import (
	"bytes"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/bperin/trust/auth/password"
)

func assertLoginStatus(t *testing.T, fx *rbacFixture, email, rawPassword string, wantStatus int) authHTTPResult {
	t.Helper()
	res := fx.request(t, http.MethodPost, "/api/auth/login", "",
		mustJSON(t, LoginRequest{Email: email, Password: rawPassword}))
	if got := res.Status; got != wantStatus {
		t.Fatalf("POST /api/auth/login for %q status = %d, want %d: %s", email, got, wantStatus, res.Body)
	}
	return res
}

func assertNoStoreHeaders(t *testing.T, res authHTTPResult) {
	t.Helper()
	if got := res.Header.Get("Cache-Control"); got != "no-store" {
		t.Errorf("Cache-Control = %q, want no-store", got)
	}
	if got := res.Header.Get("Pragma"); got != "no-cache" {
		t.Errorf("Pragma = %q, want no-cache", got)
	}
}

func assertLockoutRetryAfter(t *testing.T, res authHTTPResult) {
	t.Helper()
	retryAfter, err := strconv.Atoi(res.Header.Get("Retry-After"))
	if err != nil {
		t.Fatalf("Retry-After = %q, want integer seconds: %v", res.Header.Get("Retry-After"), err)
	}
	if retryAfter < 1 || retryAfter > int(loginLockoutWindow/time.Second) {
		t.Errorf("Retry-After = %d, want 1..%d", retryAfter, int(loginLockoutWindow/time.Second))
	}
}

// TestLoginLockoutAfterMaxFailures checks N failures keep 401, then the lock returns 429 with Retry-After.
func TestLoginLockoutAfterMaxFailures(t *testing.T) {
	fx := openRBACFixture(t)
	user := mustCreateUser(t, fx.env.store, CreateUserParams{
		Email: "lockout@example.test", PasswordHash: mustHashPassword(t, authTestPassword), Role: "viewer",
	})
	for attempt := 1; attempt <= loginMaxFailures; attempt++ {
		res := assertLoginStatus(t, fx, user.Email, "wrong-password", http.StatusUnauthorized)
		if got := res.Header.Get("Retry-After"); got != "" {
			t.Errorf("failure %d Retry-After = %q, want none before the lock", attempt, got)
		}
	}

	res := assertLoginStatus(t, fx, user.Email, authTestPassword, http.StatusTooManyRequests)
	assertLockoutRetryAfter(t, res)
	assertNoStoreHeaders(t, res)
	if got := res.Header.Get("WWW-Authenticate"); got != "" {
		t.Errorf("429 WWW-Authenticate = %q, want none", got)
	}
	if strings.Contains(string(res.Body), `"token"`) {
		t.Errorf("429 body leaked a token: %s", res.Body)
	}

	result, err := fx.auth.Login(t.Context(), user.Email, authTestPassword)
	if !errors.Is(err, ErrTooManyAttempts) {
		t.Fatalf("Auth.Login while locked error = %v, want ErrTooManyAttempts", err)
	}
	var locked *LoginLockedError
	if !errors.As(err, &locked) {
		t.Fatalf("Auth.Login while locked error = %T, want *LoginLockedError", err)
	}
	if locked.RetryAfter <= 0 || locked.RetryAfter > loginLockoutWindow {
		t.Errorf("locked RetryAfter = %v, want (0, %v]", locked.RetryAfter, loginLockoutWindow)
	}
	if result.Token != "" {
		t.Errorf("locked login returned a token")
	}
}

// TestLoginLockoutIsPerEmailAndNormalized checks normalized keys, per-email isolation, and unknown-email lockout.
func TestLoginLockoutIsPerEmailAndNormalized(t *testing.T) {
	fx := openRBACFixture(t)
	locked := mustCreateUser(t, fx.env.store, CreateUserParams{
		Email: "lock-a@example.test", PasswordHash: mustHashPassword(t, authTestPassword), Role: "viewer",
	})
	other := mustCreateUser(t, fx.env.store, CreateUserParams{
		Email: "lock-b@example.test", PasswordHash: mustHashPassword(t, authTestPassword), Role: "viewer",
	})
	for i := 0; i < loginMaxFailures; i++ {
		assertLoginStatus(t, fx, locked.Email, "wrong-password", http.StatusUnauthorized)
	}
	assertLoginStatus(t, fx, "  Lock-A@Example.Test ", authTestPassword, http.StatusTooManyRequests)
	assertLoginStatus(t, fx, other.Email, authTestPassword, http.StatusOK)

	const unknown = "lock-unknown@example.test"
	for i := 0; i < loginMaxFailures; i++ {
		assertLoginStatus(t, fx, unknown, "unknown-account-password", http.StatusUnauthorized)
	}
	assertLoginStatus(t, fx, unknown, "unknown-account-password", http.StatusTooManyRequests)
	assertLoginStatus(t, fx, "  LOCK-UNKNOWN@Example.Test ", "unknown-account-password", http.StatusTooManyRequests)
}

// TestLoginLockoutExpiresAndSuccessResetsCounter injects the clock to test lock expiry and success reset.
func TestLoginLockoutExpiresAndSuccessResetsCounter(t *testing.T) {
	fx := openRBACFixture(t)
	user := mustCreateUser(t, fx.env.store, CreateUserParams{
		Email: "lock-expiry@example.test", PasswordHash: mustHashPassword(t, authTestPassword), Role: "viewer",
	})
	clock := time.Now()
	fx.auth.loginLimiter.now = func() time.Time { return clock }

	for i := 0; i < loginMaxFailures; i++ {
		assertLoginStatus(t, fx, user.Email, "wrong-password", http.StatusUnauthorized)
	}
	assertLoginStatus(t, fx, user.Email, authTestPassword, http.StatusTooManyRequests)

	clock = clock.Add(2 * time.Minute)
	res := assertLoginStatus(t, fx, user.Email, authTestPassword, http.StatusTooManyRequests)
	if got := res.Header.Get("Retry-After"); got != "180" {
		t.Errorf("Retry-After after 2m of a 5m lock = %q, want 180", got)
	}

	clock = clock.Add(loginLockoutWindow)
	assertLoginStatus(t, fx, user.Email, authTestPassword, http.StatusOK)

	// Each success clears the four failures before it; without the reset the
	// second round would reach loginMaxFailures and return 429.
	for round := 0; round < 2; round++ {
		for i := 0; i < loginMaxFailures-1; i++ {
			assertLoginStatus(t, fx, user.Email, "wrong-password", http.StatusUnauthorized)
		}
		assertLoginStatus(t, fx, user.Email, authTestPassword, http.StatusOK)
	}
	for i := 0; i < loginMaxFailures-1; i++ {
		assertLoginStatus(t, fx, user.Email, "wrong-password", http.StatusUnauthorized)
	}
	assertLoginStatus(t, fx, user.Email, authTestPassword, http.StatusOK)
}

// TestLoginLockoutConcurrent drives the limiter and audit trail from concurrent goroutines under -race.
func TestLoginLockoutConcurrent(t *testing.T) {
	fx := openRBACFixture(t)
	user := mustCreateUser(t, fx.env.store, CreateUserParams{
		Email: "race-lockout@example.test", PasswordHash: mustHashPassword(t, authTestPassword), Role: "viewer",
	})
	const attempts = 12
	ctx := t.Context()
	var wg sync.WaitGroup
	results := make(chan error, attempts)
	for i := 0; i < attempts; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, err := fx.auth.Login(ctx, user.Email, "wrong-password")
			results <- err
		}()
	}
	wg.Wait()
	close(results)
	for err := range results {
		if !errors.Is(err, ErrInvalidCredentials) && !errors.Is(err, ErrTooManyAttempts) {
			t.Errorf("concurrent wrong-password login error = %v, want ErrInvalidCredentials or ErrTooManyAttempts", err)
		}
	}
	if _, err := fx.auth.Login(ctx, user.Email, authTestPassword); !errors.Is(err, ErrTooManyAttempts) {
		t.Errorf("login after concurrent failures error = %v, want ErrTooManyAttempts", err)
	}

	events := listEvents(t, fx.env.store, user.ID)
	loginEvents := 0
	for _, event := range events {
		if event.Kind == string(EventLoginSucceeded) {
			t.Errorf("concurrent wrong-password attempt wrote a success event: %+v", event)
		}
		if event.Kind == string(EventLoginFailed) {
			loginEvents++
		}
	}
	if loginEvents != attempts+1 {
		t.Errorf("login audit rows = %d, want one per attempt (%d)", loginEvents, attempts+1)
	}
}

// newTestLoginLimiter builds a limiter over an injected clock for unit tests.
func newTestLoginLimiter(clock *time.Time, maxEntries int) *loginLimiter {
	return &loginLimiter{
		attempts:   make(map[string]*loginAttempt),
		now:        func() time.Time { return *clock },
		maxEntries: maxEntries,
	}
}

// TestLoginLimiterIdleExpiry checks that an unlocked failure counter expires
// lazily when the key is next read.
func TestLoginLimiterIdleExpiry(t *testing.T) {
	clock := time.Unix(1_700_000_000, 0)
	limiter := newTestLoginLimiter(&clock, 3)
	limiter.recordFailure("idle")
	clock = clock.Add(loginAttemptTTL - time.Second)
	if _, locked := limiter.retryAfter("idle"); locked {
		t.Error("idle email locked before the threshold")
	}
	if len(limiter.attempts) != 1 {
		t.Fatalf("idle entry count = %d, want 1 before TTL", len(limiter.attempts))
	}
	clock = clock.Add(2 * time.Second)
	if _, locked := limiter.retryAfter("idle"); locked {
		t.Error("idle email locked after TTL")
	}
	if len(limiter.attempts) != 0 {
		t.Errorf("idle entry count = %d, want 0 after lazy expiry", len(limiter.attempts))
	}
}

// TestLoginLimiterLockExpiryResetsCount checks that a lock expires after its
// window and restarts the consecutive-failure count.
func TestLoginLimiterLockExpiryResetsCount(t *testing.T) {
	clock := time.Unix(1_700_000_000, 0)
	limiter := newTestLoginLimiter(&clock, 3)
	for i := 0; i < loginMaxFailures; i++ {
		limiter.recordFailure("locked")
	}
	if after, locked := limiter.retryAfter("locked"); !locked || after <= 0 || after > loginLockoutWindow {
		t.Fatalf("retryAfter(locked) = (%v, %t), want locked within %v", after, locked, loginLockoutWindow)
	}
	clock = clock.Add(loginLockoutWindow)
	if _, locked := limiter.retryAfter("locked"); locked {
		t.Error("lock did not expire after loginLockoutWindow")
	}
	if len(limiter.attempts) != 0 {
		t.Errorf("expired lock entry count = %d, want 0", len(limiter.attempts))
	}
	for i := 0; i < loginMaxFailures-1; i++ {
		limiter.recordFailure("reset")
	}
	if _, locked := limiter.retryAfter("reset"); locked {
		t.Error("failure count did not restart after lock expiry")
	}
}

// TestLoginLimiterBoundsMap checks that the attempt map is bounded and that
// expired entries are swept before the oldest key is evicted.
func TestLoginLimiterBoundsMap(t *testing.T) {
	clock := time.Unix(1_700_000_000, 0)
	limiter := newTestLoginLimiter(&clock, 3)
	limiter.recordFailure("a")
	clock = clock.Add(time.Second)
	limiter.recordFailure("b")
	clock = clock.Add(time.Second)
	limiter.recordFailure("c")
	clock = clock.Add(time.Second)
	limiter.recordFailure("d")
	if len(limiter.attempts) != limiter.maxEntries {
		t.Fatalf("attempt map size = %d, want bounded at %d", len(limiter.attempts), limiter.maxEntries)
	}
	if _, ok := limiter.attempts["a"]; ok {
		t.Error("oldest entry a was not evicted at capacity")
	}
	if _, ok := limiter.attempts["d"]; !ok {
		t.Error("newest entry d was not admitted at capacity")
	}
	clock = clock.Add(loginAttemptTTL)
	limiter.recordFailure("e")
	if len(limiter.attempts) != 1 {
		t.Errorf("attempt map size after sweeping expired entries = %d, want 1", len(limiter.attempts))
	}
	if _, ok := limiter.attempts["e"]; !ok {
		t.Error("entry e missing after sweeping expired entries")
	}
}

// TestLoginTimingEqualizationStatus checks dummy-hash parameters and statuses on both timing paths.
func TestLoginTimingEqualizationStatus(t *testing.T) {
	fx := openRBACFixture(t)
	bcryptParams := func(hash string) string {
		parts := strings.Split(hash, "$")
		if len(parts) < 3 {
			t.Fatalf("malformed bcrypt hash %q", hash)
		}
		return parts[1] + "$" + parts[2]
	}
	if got, want := bcryptParams(dummyPasswordHash), bcryptParams(fx.viewer.PasswordHash); got != want {
		t.Errorf("dummy hash parameters = %q, want %q (same bcrypt cost as real hashes)", got, want)
	}
	if err := password.Verify(dummyPasswordHash, loginDummyPassword); err != nil {
		t.Errorf("dummy hash does not verify the fixed dummy password: %v", err)
	}

	cases := []struct {
		name     string
		email    string
		password string
	}{
		{"unknown normal password", "timing-unknown@example.test", "some-password"},
		{"unknown empty password", "timing-unknown@example.test", ""},
		{"unknown over-length password", "timing-unknown@example.test", strings.Repeat("x", 73)},
		{"unknown dummy password", "timing-unknown@example.test", loginDummyPassword},
		{"known dummy password", fx.viewer.Email, loginDummyPassword},
		{"known over-length password", fx.viewer.Email, strings.Repeat("x", 73)},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			res := assertLoginStatus(t, fx, tc.email, tc.password, http.StatusUnauthorized)
			if strings.Contains(string(res.Body), `"token"`) {
				t.Errorf("failed login leaked a token: %s", res.Body)
			}
		})
	}
}

// TestLoginSucceedsWhenAuditAppendFails checks audit errors only warn and leave 200/401 outcomes intact.
func TestLoginSucceedsWhenAuditAppendFails(t *testing.T) {
	env := openTestEnv(t)
	store := env.store
	ctx := t.Context()
	mustUpsertRole(t, store, "viewer", "admin", []string{"series:read"})
	user := mustCreateUser(t, store, CreateUserParams{
		Email: "audit-down@example.test", PasswordHash: mustHashPassword(t, authTestPassword), Role: "viewer",
	})
	auth, err := NewAuth(ctx, store, testAuthConfig())
	if err != nil {
		t.Fatalf("NewAuth: %v", err)
	}
	server := newAuthTestServer(t, auth)
	if _, err := env.pool.Exec(ctx, `DROP TABLE user_events`); err != nil {
		t.Fatalf("drop user_events: %v", err)
	}
	var logs bytes.Buffer
	previous := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(&logs, nil)))
	defer slog.SetDefault(previous)

	res := doAuthRequest(t, http.MethodPost, server.URL+"/api/auth/login", "",
		mustJSON(t, LoginRequest{Email: user.Email, Password: authTestPassword}))
	if got := res.Status; got != http.StatusOK {
		t.Fatalf("login with unavailable audit table status = %d, want 200: %s", got, res.Body)
	}
	var payload LoginResponse
	if err := json.Unmarshal(res.Body, &payload); err != nil {
		t.Fatalf("decode login response: %v", err)
	}
	if payload.Token == "" {
		t.Fatal("login with unavailable audit table returned an empty token")
	}
	if _, err := auth.signer.Verify(ctx, payload.Token); err != nil {
		t.Errorf("minted token does not verify: %v", err)
	}
	if !strings.Contains(logs.String(), "auth: append login audit event") {
		t.Errorf("audit append failure was not logged: %s", logs.String())
	}

	failure := doAuthRequest(t, http.MethodPost, server.URL+"/api/auth/login", "",
		mustJSON(t, LoginRequest{Email: user.Email, Password: "wrong-password"}))
	if got := failure.Status; got != http.StatusUnauthorized {
		t.Fatalf("failed login with unavailable audit table status = %d, want 401: %s", got, failure.Body)
	}
}
