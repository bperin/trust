package users

import (
	"context"
	"errors"
	"slices"
	"testing"
	"time"

	"github.com/bperin/trust/auth/httpauth"
	"github.com/bperin/trust/auth/password"
)

const authTestPassword = "correct horse battery staple"

func mustHashPassword(t *testing.T, raw string) string {
	t.Helper()
	hash, err := password.Hash(raw)
	if err != nil {
		t.Fatalf("password.Hash: %v", err)
	}
	return hash
}

func testAuthConfig() AuthConfig {
	return AuthConfig{
		Secret:   []byte("test-jwt-secret"),
		TTL:      time.Hour,
		Issuer:   DefaultIssuer,
		Audience: DefaultAudience,
	}
}

func TestNewAuthBuildsRoleSetFromSeededRoles(t *testing.T) {
	env := openTestEnv(t)
	auth, err := NewAuth(t.Context(), env.store, testAuthConfig())
	if err != nil {
		t.Fatalf("NewAuth: %v", err)
	}
	want := []string{
		"correlations:read", "search:read", "series:read",
		"users:read", "writer:write",
	}
	if got := auth.Capabilities("admin"); !slices.Equal(got, want) {
		t.Errorf("Capabilities(admin) = %v, want %v", got, want)
	}
	if got := auth.Capabilities("ghost"); len(got) != 0 {
		t.Errorf("Capabilities(ghost) = %v, want empty", got)
	}
}

func TestAuthLogin(t *testing.T) {
	env := openTestEnv(t)
	store := env.store
	ctx := t.Context()
	mustUpsertRole(t, store, "viewer", "admin", []string{"series:read"})
	hash := mustHashPassword(t, authTestPassword)
	viewer := mustCreateUser(t, store, CreateUserParams{
		Email: "Viewer@Example.Test", DisplayName: "Vera Viewer", PasswordHash: hash, Role: "viewer",
	})
	disabled := mustCreateUser(t, store, CreateUserParams{
		Email: "disabled@example.test", PasswordHash: hash, Role: "viewer",
	})
	if _, err := store.UpdateUserStatus(ctx, disabled.ID, StatusDisabled, "test"); err != nil {
		t.Fatalf("disable user: %v", err)
	}
	auth, err := NewAuth(ctx, store, testAuthConfig())
	if err != nil {
		t.Fatalf("NewAuth: %v", err)
	}
	cases := []struct {
		name     string
		email    string
		password string
		wantErr  bool
	}{
		{"active user", "viewer@example.test", authTestPassword, false},
		{"normalizes email case and whitespace", "  Viewer@Example.Test ", authTestPassword, false},
		{"wrong password", "viewer@example.test", "wrong password", true},
		{"unknown email", "nobody@example.test", authTestPassword, true},
		{"disabled user", "disabled@example.test", authTestPassword, true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			result, err := auth.Login(ctx, tc.email, tc.password)
			if tc.wantErr {
				if !errors.Is(err, ErrInvalidCredentials) {
					t.Errorf("Login(%q) error = %v, want %v", tc.email, err, ErrInvalidCredentials)
				}
				if result.Token != "" {
					t.Errorf("Login(%q) token = %q, want empty", tc.email, result.Token)
				}
				return
			}
			if err != nil {
				t.Fatalf("Login(%q): %v", tc.email, err)
			}
			identity := verifyMintedToken(t, auth, result.Token)
			assertLoginResult(t, result, viewer, identity)
			assertTokenIdentity(t, identity, viewer)
		})
	}
}

func verifyMintedToken(t *testing.T, auth *Auth, token string) httpauth.Identity {
	t.Helper()
	if token == "" {
		t.Fatal("Login token is empty")
	}
	identity, err := auth.signer.Verify(t.Context(), token)
	if err != nil {
		t.Fatalf("verify minted token: %v", err)
	}
	return identity
}

func assertLoginResult(t *testing.T, result LoginResult, viewer User, identity httpauth.Identity) {
	t.Helper()
	if got, want := result.User.ID, viewer.ID; got != want {
		t.Errorf("Login user id = %q, want %q", got, want)
	}
	if got, want := result.User.Email, "viewer@example.test"; got != want {
		t.Errorf("Login user email = %q, want %q", got, want)
	}
	if !result.ExpiresAt.Equal(identity.ExpiresAt) {
		t.Errorf("expiresAt = %v, want token exp %v", result.ExpiresAt, identity.ExpiresAt)
	}
	if !result.ExpiresAt.After(time.Now()) {
		t.Errorf("expiresAt = %v, want a future time", result.ExpiresAt)
	}
}

func assertTokenIdentity(t *testing.T, identity httpauth.Identity, viewer User) {
	t.Helper()
	if got, want := identity.Subject, viewer.ID; got != want {
		t.Errorf("token subject = %q, want %q", got, want)
	}
	if got, want := identity.Email, viewer.Email; got != want {
		t.Errorf("token email = %q, want %q", got, want)
	}
	if got, want := identity.TokenVersion, int64(viewer.AuthVersion); got != want {
		t.Errorf("token version = %d, want %d", got, want)
	}
	if !identity.EmailVerified {
		t.Error("token email_verified = false, want true")
	}
}

func TestAuthResolve(t *testing.T) {
	env := openTestEnv(t)
	store := env.store
	ctx := t.Context()
	mustUpsertRole(t, store, "viewer", "admin", []string{"series:read"})
	hash := mustHashPassword(t, authTestPassword)
	active := mustCreateUser(t, store, CreateUserParams{
		Email: "active@example.test", PasswordHash: hash, Role: "viewer",
	})
	disabled := mustCreateUser(t, store, CreateUserParams{
		Email: "disabled@example.test", PasswordHash: hash, Role: "viewer",
	})
	disabled, err := store.UpdateUserStatus(ctx, disabled.ID, StatusDisabled, "test")
	if err != nil {
		t.Fatalf("disable user: %v", err)
	}
	auth, err := NewAuth(ctx, store, testAuthConfig())
	if err != nil {
		t.Fatalf("NewAuth: %v", err)
	}
	cases := []struct {
		name    string
		id      httpauth.Identity
		wantErr error
	}{
		{"fresh identity", httpauth.Identity{Subject: active.ID, TokenVersion: int64(active.AuthVersion)}, nil},
		{"stale auth version", httpauth.Identity{Subject: active.ID, TokenVersion: int64(active.AuthVersion) - 1}, httpauth.ErrForbidden},
		{"disabled user with current version", httpauth.Identity{Subject: disabled.ID, TokenVersion: int64(disabled.AuthVersion)}, httpauth.ErrForbidden},
		{"unknown subject", httpauth.Identity{Subject: "ghost-user", TokenVersion: 1}, ErrUserNotFound},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			user, err := auth.Resolve(ctx, tc.id)
			if tc.wantErr != nil {
				if !errors.Is(err, tc.wantErr) {
					t.Errorf("Resolve(%+v) error = %v, want %v", tc.id, err, tc.wantErr)
				}
				return
			}
			if err != nil {
				t.Fatalf("Resolve(%+v): %v", tc.id, err)
			}
			if got, want := user.ID, tc.id.Subject; got != want {
				t.Errorf("Resolve user id = %q, want %q", got, want)
			}
		})
	}
}

func TestNewAuthAppliesDefaults(t *testing.T) {
	env := openTestEnv(t)
	hash := mustHashPassword(t, authTestPassword)
	user := mustCreateUser(t, env.store, CreateUserParams{
		Email: "ttl@example.test", PasswordHash: hash, Role: "admin",
	})
	cases := []struct {
		name         string
		cfg          AuthConfig
		wantTTL      time.Duration
		wantIssuer   string
		wantAudience string
	}{
		{
			name:         "zero config uses defaults",
			cfg:          AuthConfig{Secret: []byte("secret-a")},
			wantTTL:      DefaultTokenTTL,
			wantIssuer:   DefaultIssuer,
			wantAudience: DefaultAudience,
		},
		{
			name: "explicit claims and TTL",
			cfg: AuthConfig{
				Secret: []byte("secret-b"), TTL: 30 * time.Minute,
				Issuer: "issuer-x", Audience: "audience-y",
			},
			wantTTL:      30 * time.Minute,
			wantIssuer:   "issuer-x",
			wantAudience: "audience-y",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			auth, err := NewAuth(t.Context(), env.store, tc.cfg)
			if err != nil {
				t.Fatalf("NewAuth: %v", err)
			}
			result, err := auth.Login(t.Context(), user.Email, authTestPassword)
			if err != nil {
				t.Fatalf("Login: %v", err)
			}
			identity, err := auth.signer.Verify(t.Context(), result.Token)
			if err != nil {
				t.Fatalf("verify token: %v", err)
			}
			if got := identity.Issuer; got != tc.wantIssuer {
				t.Errorf("token issuer = %q, want %q", got, tc.wantIssuer)
			}
			if got := identity.Audience; !slices.Equal(got, []string{tc.wantAudience}) {
				t.Errorf("token audience = %v, want [%s]", got, tc.wantAudience)
			}
			remaining := time.Until(result.ExpiresAt)
			if remaining > tc.wantTTL || remaining < tc.wantTTL-5*time.Second {
				t.Errorf("token remaining TTL = %v, want about %v", remaining, tc.wantTTL)
			}
		})
	}
}

// TestReloadRolesFailureDegradesAuthority checks that a failed store read or
// role-tree rebuild fails closed: capability authority denies until a later
// reload succeeds, then the rebuilt tree is live again.
func TestReloadRolesFailureDegradesAuthority(t *testing.T) {
	env := openTestEnv(t)
	auth, err := NewAuth(t.Context(), env.store, testAuthConfig())
	if err != nil {
		t.Fatalf("NewAuth: %v", err)
	}
	mustUpsertRole(t, env.store, "viewer", "admin", []string{"series:read"})
	if err := auth.ReloadRoles(t.Context()); err != nil {
		t.Fatalf("ReloadRoles: %v", err)
	}
	want := []string{"series:read"}

	canceled, cancel := context.WithCancel(t.Context())
	cancel()
	if err := auth.ReloadRoles(canceled); err == nil {
		t.Fatal("ReloadRoles with canceled context = nil, want error")
	}
	assertAuthorityDegraded(t, auth)

	if _, err := env.pool.Exec(t.Context(), `INSERT INTO roles (name, admin) VALUES ('orphan', 'ghost')`); err != nil {
		t.Fatalf("insert orphan role: %v", err)
	}
	if err := auth.ReloadRoles(t.Context()); !errors.Is(err, httpauth.ErrUnknownRoleAdmin) {
		t.Errorf("ReloadRoles with broken tree error = %v, want %v", err, httpauth.ErrUnknownRoleAdmin)
	}
	assertAuthorityDegraded(t, auth)

	if _, err := env.pool.Exec(t.Context(), `DELETE FROM roles WHERE name = 'orphan'`); err != nil {
		t.Fatalf("delete orphan role: %v", err)
	}
	if err := auth.ReloadRoles(t.Context()); err != nil {
		t.Fatalf("ReloadRoles after repair: %v", err)
	}
	if got := auth.Capabilities("viewer"); !slices.Equal(got, want) {
		t.Errorf("Capabilities(viewer) after repaired reload = %v, want %v", got, want)
	}
	if !auth.AllowsRoles([]string{"viewer"}, "series:read") {
		t.Error("AllowsRoles(viewer, series:read) after repaired reload = false, want true")
	}
}

func assertAuthorityDegraded(t *testing.T, auth *Auth) {
	t.Helper()
	if got := auth.Capabilities("viewer"); len(got) != 0 {
		t.Errorf("Capabilities(viewer) while degraded = %v, want none", got)
	}
	if auth.AllowsRoles([]string{"viewer"}, "series:read") {
		t.Error("AllowsRoles(viewer, series:read) while degraded = true, want false")
	}
	if auth.CanManage("admin", "viewer") != true {
		t.Error("CanManage(admin, viewer) while degraded = false, want the last loaded snapshot")
	}
}
