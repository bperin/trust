package users

import (
	stded25519 "crypto/ed25519"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/bperin/trust/auth/claims"
	trusted25519 "github.com/bperin/trust/crypto/ed25519"
	"github.com/bperin/trust/crypto/hkdf"
)

// attackDevHKDFInfo mirrors the unexported httpauth.devHKDFInfo constant. The
// DevSigner derives its Ed25519 seed from the configured secret with HKDF, so
// the adversary in these tests can reproduce the signing key from the same
// secret to forge *correctly signed* tokens with hostile claims. If the signer
// ever stops deriving keys this way, the control case in
// TestBearerTokenForgeryRejected fails loudly instead of silently skipping.
const attackDevHKDFInfo = "trust:httpauth:ed25519:v1"

func attackSignerKey(t *testing.T, secret []byte) *trusted25519.PrivateKey {
	t.Helper()
	seed, err := hkdf.DeriveKey(secret, nil, []byte(attackDevHKDFInfo), stded25519.SeedSize)
	if err != nil {
		t.Fatalf("derive dev signer seed: %v", err)
	}
	priv, err := trusted25519.NewPrivateKey(stded25519.NewKeyFromSeed(seed))
	if err != nil {
		t.Fatalf("wrap derived dev signer key: %v", err)
	}
	return priv
}

func attackClaims(subject string, version int64, now time.Time) claims.Claims {
	return claims.Claims{
		Issuer:    DefaultIssuer,
		Subject:   subject,
		Audience:  []string{DefaultAudience},
		IssuedAt:  now.Add(-10 * time.Second).Unix(),
		NotBefore: now.Add(-10 * time.Second).Unix(),
		ExpiresAt: now.Add(time.Hour).Unix(),
		ID:        "attack-jti",
		Extra: map[string]any{
			"email":          "attacker@example.test",
			"email_verified": true,
			"ver":            version,
		},
	}
}

func attackSignClaims(t *testing.T, priv *trusted25519.PrivateKey, c claims.Claims) string {
	t.Helper()
	token, err := claims.Sign(c, priv, claims.Options{
		Algorithm: "EdDSA", AllowedAlgorithms: []string{"EdDSA"},
	})
	if err != nil {
		t.Fatalf("claims.Sign: %v", err)
	}
	return token
}

func attackJWS(t *testing.T, header map[string]any, payload []byte, sign func(signingInput string) []byte) string {
	t.Helper()
	rawHeader, err := json.Marshal(header)
	if err != nil {
		t.Fatalf("encode JWS header: %v", err)
	}
	input := base64.RawURLEncoding.EncodeToString(rawHeader) + "." + base64.RawURLEncoding.EncodeToString(payload)
	var sig []byte
	if sign != nil {
		sig = sign(input)
	}
	return input + "." + base64.RawURLEncoding.EncodeToString(sig)
}

func attackJWSFromClaims(t *testing.T, priv *trusted25519.PrivateKey, header map[string]any, c claims.Claims, sign func(string) []byte) string {
	t.Helper()
	payload, err := json.Marshal(c)
	if err != nil {
		t.Fatalf("encode JWS claims: %v", err)
	}
	return attackJWS(t, header, payload, sign)
}

func attackDecodeSegment(t *testing.T, segment string) []byte {
	t.Helper()
	raw, err := base64.RawURLEncoding.DecodeString(segment)
	if err != nil {
		t.Fatalf("decode JWT segment %q: %v", segment, err)
	}
	return raw
}

// attackMutateToken keeps the original signature while rewriting one payload
// claim, which is the classic tampered-payload attack.
func attackMutateToken(t *testing.T, token string, mutate func(map[string]any)) string {
	t.Helper()
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		t.Fatalf("minted token has %d segments, want 3", len(parts))
	}
	var payload map[string]any
	if err := json.Unmarshal(attackDecodeSegment(t, parts[1]), &payload); err != nil {
		t.Fatalf("decode token payload: %v", err)
	}
	mutate(payload)
	rawPayload, err := json.Marshal(payload)
	if err != nil {
		t.Fatalf("encode mutated payload: %v", err)
	}
	return parts[0] + "." + base64.RawURLEncoding.EncodeToString(rawPayload) + "." + parts[2]
}

func attackFlipSignature(t *testing.T, token string) string {
	t.Helper()
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		t.Fatalf("minted token has %d segments, want 3", len(parts))
	}
	sig := attackDecodeSegment(t, parts[2])
	if len(sig) == 0 {
		t.Fatal("minted token signature is empty")
	}
	sig[0] ^= 0x01
	return parts[0] + "." + parts[1] + "." + base64.RawURLEncoding.EncodeToString(sig)
}

func attackTruncateSignature(t *testing.T, token string) string {
	t.Helper()
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		t.Fatalf("minted token has %d segments, want 3", len(parts))
	}
	sig := attackDecodeSegment(t, parts[2])
	if len(sig) < 8 {
		t.Fatalf("minted token signature has %d bytes, want at least 8", len(sig))
	}
	return parts[0] + "." + parts[1] + "." + base64.RawURLEncoding.EncodeToString(sig[:len(sig)-8])
}

func attackAssertNoSecretLeak(t *testing.T, res authHTTPResult, secrets ...string) {
	t.Helper()
	body := string(res.Body)
	for _, secret := range secrets {
		if secret != "" && strings.Contains(body, secret) {
			t.Errorf("response leaked secret %q: %s", secret, body)
		}
	}
}

// TestBearerTokenForgeryRejected sends a battery of forged or tampered JWTs at
// a Bearer-only operation (/api/auth/me) so that 401 can only mean signature or
// claim validation failed. Every rejection must carry the Bearer challenge and
// must not echo signing secrets or stored password material.
func TestBearerTokenForgeryRejected(t *testing.T) {
	fx := openAuthFixture(t)
	now := time.Now()
	signingKey := attackSignerKey(t, testAuthConfig().Secret)
	pub := signingKey.Public().Bytes()
	tamperSource := fx.loginToken(t, fx.viewer.Email, authTestPassword)

	hs256 := func(input string) []byte {
		mac := hmac.New(sha256.New, pub[:])
		mac.Write([]byte(input))
		return mac.Sum(nil)
	}
	noneHeader := map[string]any{"alg": "none", "typ": "JWT"}
	hsHeader := map[string]any{"alg": "HS256", "typ": "JWT"}

	validViewerClaims := func() claims.Claims {
		return attackClaims(fx.viewer.ID, int64(fx.viewer.AuthVersion), now)
	}
	expired := validViewerClaims()
	expired.IssuedAt = now.Add(-2 * time.Hour).Unix()
	expired.NotBefore = now.Add(-2 * time.Hour).Unix()
	expired.ExpiresAt = now.Add(-time.Hour).Unix()
	notYetValid := validViewerClaims()
	notYetValid.NotBefore = now.Add(10 * time.Minute).Unix()
	issuedFuture := validViewerClaims()
	issuedFuture.IssuedAt = now.Add(10 * time.Minute).Unix()
	missingSubject := validViewerClaims()
	missingSubject.Subject = ""
	missingExpiry := validViewerClaims()
	missingExpiry.ExpiresAt = 0

	otherKey, _, err := trusted25519.GenerateKey()
	if err != nil {
		t.Fatalf("generate unrelated Ed25519 key: %v", err)
	}

	cases := []struct {
		name       string
		token      string
		wantStatus int
	}{
		{"control: token re-signed with derived key is accepted", attackSignClaims(t, signingKey, validViewerClaims()), http.StatusOK},
		{"tampered payload: subject swapped to admin", attackMutateToken(t, tamperSource, func(p map[string]any) {
			p["sub"] = fx.admin.ID
		}), http.StatusUnauthorized},
		{"tampered payload: auth version bumped", attackMutateToken(t, tamperSource, func(p map[string]any) {
			p["ver"] = float64(fx.viewer.AuthVersion + 1)
		}), http.StatusUnauthorized},
		{"tampered payload: unsupported role claim injected", attackMutateToken(t, tamperSource, func(p map[string]any) {
			p["role"] = "admin"
		}), http.StatusUnauthorized},
		{"tampered signature: first byte flipped", attackFlipSignature(t, tamperSource), http.StatusUnauthorized},
		{"truncated signature: eight bytes removed", attackTruncateSignature(t, tamperSource), http.StatusUnauthorized},
		{"alg none with empty signature", attackJWSFromClaims(t, nil, noneHeader, validViewerClaims(), nil), http.StatusUnauthorized},
		{"alg HS256 signed with the Ed25519 public key", attackJWSFromClaims(t, nil, hsHeader, validViewerClaims(), hs256), http.StatusUnauthorized},
		{"signed by a different Ed25519 key", attackSignClaims(t, otherKey, validViewerClaims()), http.StatusUnauthorized},
		{"wrong issuer", func() string {
			c := validViewerClaims()
			c.Issuer = "attacker"
			return attackSignClaims(t, signingKey, c)
		}(), http.StatusUnauthorized},
		{"wrong audience", func() string {
			c := validViewerClaims()
			c.Audience = []string{"attacker-api"}
			return attackSignClaims(t, signingKey, c)
		}(), http.StatusUnauthorized},
		{"expired token", attackSignClaims(t, signingKey, expired), http.StatusUnauthorized},
		{"not-before in the future", attackSignClaims(t, signingKey, notYetValid), http.StatusUnauthorized},
		{"issued-at in the future", attackSignClaims(t, signingKey, issuedFuture), http.StatusUnauthorized},
		{"missing subject", attackSignClaims(t, signingKey, missingSubject), http.StatusUnauthorized},
		{"missing expiry", attackSignClaims(t, signingKey, missingExpiry), http.StatusUnauthorized},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			res := doAuthRequest(t, http.MethodGet, fx.server.URL+"/api/auth/me", tc.token, "")
			if got := res.Status; got != tc.wantStatus {
				t.Fatalf("GET /api/auth/me status = %d, want %d: %s", got, tc.wantStatus, res.Body)
			}
			if tc.wantStatus == http.StatusOK {
				var body MeResponse
				if err := json.Unmarshal(res.Body, &body); err != nil {
					t.Fatalf("decode me response: %v", err)
				}
				if got := body.User; got != (UserView{ID: fx.viewer.ID, Email: "viewer@example.test", DisplayName: "Vera Viewer", Role: "viewer", Status: string(StatusActive)}) {
					t.Errorf("re-signed control user = %+v, want viewer", got)
				}
				return
			}
			assertChallenge(t, res, true)
			attackAssertNoSecretLeak(t, res, "test-jwt-secret", authTestPassword, fx.viewer.PasswordHash, tamperSource, fx.adminToken)
		})
	}
}

// TestTokenRoleClaimIsIgnored proves the token carries no authority of its own:
// even a correctly signed token with extra role/admin claims is authorized only
// from the current database user and the startup RoleSet.
func TestTokenRoleClaimIsIgnored(t *testing.T) {
	fx := openAuthFixture(t)
	key := attackSignerKey(t, testAuthConfig().Secret)
	c := attackClaims(fx.viewer.ID, int64(fx.viewer.AuthVersion), time.Now())
	c.Extra["role"] = "admin"
	c.Extra["admin"] = true
	c.Extra["capabilities"] = []string{"*"}
	token := attackSignClaims(t, key, c)

	me := doAuthRequest(t, http.MethodGet, fx.server.URL+"/api/auth/me", token, "")
	if got := me.Status; got != http.StatusOK {
		t.Fatalf("GET /api/auth/me status = %d, want 200: %s", got, me.Body)
	}
	var body MeResponse
	if err := json.Unmarshal(me.Body, &body); err != nil {
		t.Fatalf("decode me response: %v", err)
	}
	if got := body.User.Role; got != "viewer" {
		t.Errorf("me role = %q, want database role %q", got, "viewer")
	}
	users := doAuthRequest(t, http.MethodGet, fx.server.URL+"/api/users", token, "")
	if got := users.Status; got != http.StatusForbidden {
		t.Errorf("token-claimed admin on GET /api/users status = %d, want 403: %s", got, users.Body)
	}
	roles := doAuthRequest(t, http.MethodPut, fx.server.URL+"/api/roles/token-made", token, `{"admin":"admin","capabilities":["*"]}`)
	if got := roles.Status; got != http.StatusForbidden {
		t.Errorf("token-claimed admin on PUT /api/roles status = %d, want 403: %s", got, roles.Body)
	}
}

// TestBearerTokenVersionAndAccountLifecycle covers token version binding and
// revocation: stale versions, versions borrowed from another subject, disabled
// accounts (403) and deleted subjects (401).
func TestBearerTokenVersionAndAccountLifecycle(t *testing.T) {
	fx := openAuthFixture(t)
	key := attackSignerKey(t, testAuthConfig().Secret)
	now := time.Now()

	assertBearerVersionCases(t, fx, key, now)
	assertBearerRevocationAfterRotation(t, fx, key, now)
	assertDeletedAndDisabledBearerSubjects(t, fx)
}

func assertBearerVersionCases(t *testing.T, fx *authFixture, key *trusted25519.PrivateKey, now time.Time) {
	t.Helper()
	versionCases := []struct {
		name       string
		build      func() string
		wantStatus int
	}{
		{"current version control", func() string {
			return attackSignClaims(t, key, attackClaims(fx.viewer.ID, int64(fx.viewer.AuthVersion), now))
		}, http.StatusOK},
		{"version borrowed from another user", func() string {
			return attackSignClaims(t, key, attackClaims(fx.viewer.ID, int64(fx.admin.AuthVersion+1), now))
		}, http.StatusForbidden},
		{"missing ver claim", func() string {
			c := attackClaims(fx.viewer.ID, 0, now)
			delete(c.Extra, "ver")
			return attackSignClaims(t, key, c)
		}, http.StatusForbidden},
		{"ver claim with wrong type", func() string {
			c := attackClaims(fx.viewer.ID, 0, now)
			c.Extra["ver"] = "1"
			return attackSignClaims(t, key, c)
		}, http.StatusForbidden},
	}
	for _, tc := range versionCases {
		t.Run(tc.name, func(t *testing.T) {
			res := doAuthRequest(t, http.MethodGet, fx.server.URL+"/api/auth/me", tc.build(), "")
			if got := res.Status; got != tc.wantStatus {
				t.Fatalf("GET /api/auth/me status = %d, want %d: %s", got, tc.wantStatus, res.Body)
			}
			if tc.wantStatus == http.StatusForbidden {
				assertChallenge(t, res, false)
			}
		})
	}
}

func assertBearerRevocationAfterRotation(t *testing.T, fx *authFixture, key *trusted25519.PrivateKey, now time.Time) {
	t.Helper()
	store := fx.env.store
	ctx := t.Context()
	adminToken := fx.adminToken
	viewerToken := fx.viewerToken
	// Bumping auth_version revokes every token minted before the bump, including
	// correctly signed tokens, while other users' tokens stay valid.
	if _, err := store.UpdateUserPassword(ctx, fx.viewer.ID, mustHashPassword(t, "rotated-attack-password"), "attack"); err != nil {
		t.Fatalf("rotate viewer password: %v", err)
	}
	t.Run("stale login token after auth_version bump", func(t *testing.T) {
		res := doAuthRequest(t, http.MethodGet, fx.server.URL+"/api/auth/me", viewerToken, "")
		if got := res.Status; got != http.StatusForbidden {
			t.Fatalf("GET /api/auth/me status = %d, want 403: %s", got, res.Body)
		}
		assertChallenge(t, res, false)
	})
	t.Run("stale version from custom signed token", func(t *testing.T) {
		res := doAuthRequest(t, http.MethodGet, fx.server.URL+"/api/auth/me",
			attackSignClaims(t, key, attackClaims(fx.viewer.ID, int64(fx.viewer.AuthVersion), now)), "")
		if got := res.Status; got != http.StatusForbidden {
			t.Fatalf("GET /api/auth/me status = %d, want 403: %s", got, res.Body)
		}
	})
	t.Run("other user's token unaffected by bump", func(t *testing.T) {
		res := doAuthRequest(t, http.MethodGet, fx.server.URL+"/api/auth/me", adminToken, "")
		if got := res.Status; got != http.StatusOK {
			t.Fatalf("admin GET /api/auth/me status = %d, want 200: %s", got, res.Body)
		}
	})
	t.Run("rotated password issues a fresh usable token", func(t *testing.T) {
		fresh := fx.loginToken(t, fx.viewer.Email, "rotated-attack-password")
		res := doAuthRequest(t, http.MethodGet, fx.server.URL+"/api/auth/me", fresh, "")
		if got := res.Status; got != http.StatusOK {
			t.Fatalf("GET /api/auth/me with fresh token status = %d, want 200: %s", got, res.Body)
		}
	})
}

func assertDeletedAndDisabledBearerSubjects(t *testing.T, fx *authFixture) {
	t.Helper()
	store := fx.env.store
	ctx := t.Context()
	// A deleted subject is unauthenticated (401), even with a correctly signed
	// token whose version was current at deletion time.
	deleted := mustCreateUser(t, store, CreateUserParams{
		Email: "deleted-attack@example.test", PasswordHash: mustHashPassword(t, authTestPassword), Role: "viewer",
	})
	deletedToken, err := fx.auth.signer.Mint(deleted.ID, deleted.Email, true, int64(deleted.AuthVersion))
	if err != nil {
		t.Fatalf("mint deleted user token: %v", err)
	}
	if err := store.DeleteUser(ctx, deleted.ID, "attack"); err != nil {
		t.Fatalf("delete subject: %v", err)
	}

	// A disabled subject with a correctly signed, current-version token is
	// authenticated but forbidden (403). Mint after the status change so this is
	// the disabled branch of Resolve, not the stale-version branch.
	disabled := mustCreateUser(t, store, CreateUserParams{
		Email: "disabled-attack@example.test", PasswordHash: mustHashPassword(t, authTestPassword), Role: "viewer",
	})
	disabled, err = store.UpdateUserStatus(ctx, disabled.ID, StatusDisabled, "attack")
	if err != nil {
		t.Fatalf("disable subject: %v", err)
	}
	disabledToken, err := fx.auth.signer.Mint(disabled.ID, disabled.Email, true, int64(disabled.AuthVersion))
	if err != nil {
		t.Fatalf("mint disabled user token: %v", err)
	}

	stateCases := []struct {
		name          string
		token         string
		path          string
		wantStatus    int
		wantChallenge bool
	}{
		{"deleted subject on me", deletedToken, "/api/auth/me", http.StatusUnauthorized, true},
		{"deleted subject on series", deletedToken, "/api/series", http.StatusUnauthorized, true},
		{"disabled subject on me", disabledToken, "/api/auth/me", http.StatusForbidden, false},
		{"disabled subject on series", disabledToken, "/api/series", http.StatusForbidden, false},
	}
	for _, tc := range stateCases {
		t.Run(tc.name, func(t *testing.T) {
			res := doAuthRequest(t, http.MethodGet, fx.server.URL+tc.path, tc.token, "")
			if got := res.Status; got != tc.wantStatus {
				t.Fatalf("GET %s status = %d, want %d: %s", tc.path, got, tc.wantStatus, res.Body)
			}
			assertChallenge(t, res, tc.wantChallenge)
			attackAssertNoSecretLeak(t, res, "test-jwt-secret", authTestPassword, deleted.PasswordHash, fx.admin.PasswordHash)
		})
	}
}

// TestValidBearerTokenIsStatelessAndReplayable documents that tokens are
// stateless JWTs: no jti replay cache exists, so the same valid token is
// accepted for every request until it expires or its user's auth_version bumps.
func TestValidBearerTokenIsStatelessAndReplayable(t *testing.T) {
	fx := openAuthFixture(t)
	want := UserView{ID: fx.viewer.ID, Email: "viewer@example.test", DisplayName: "Vera Viewer", Role: "viewer", Status: string(StatusActive)}
	for i := range 5 {
		res := doAuthRequest(t, http.MethodGet, fx.server.URL+"/api/auth/me", fx.viewerToken, "")
		if got := res.Status; got != http.StatusOK {
			t.Fatalf("replay %d: GET /api/auth/me status = %d, want 200: %s", i, got, res.Body)
		}
		var body MeResponse
		if err := json.Unmarshal(res.Body, &body); err != nil {
			t.Fatalf("replay %d: decode me response: %v", i, err)
		}
		if got := body.User; got != want {
			t.Errorf("replay %d: me user = %+v, want %+v", i, got, want)
		}
	}
	if got := doAuthRequest(t, http.MethodGet, fx.server.URL+"/api/series", fx.viewerToken, "").Status; got != http.StatusOK {
		t.Errorf("replayed token on GET /api/series status = %d, want 200", got)
	}
	// Two independently minted tokens for the same user are both accepted:
	// there is no single-session-per-user server state.
	second := fx.loginToken(t, fx.viewer.Email, authTestPassword)
	if second == fx.viewerToken {
		t.Log("second login returned the identical token string (same iat/jti collision); still stateless")
	}
	for _, token := range []string{fx.viewerToken, second} {
		if got := doAuthRequest(t, http.MethodGet, fx.server.URL+"/api/auth/me", token, "").Status; got != http.StatusOK {
			t.Errorf("independently minted token on GET /api/auth/me status = %d, want 200", got)
		}
	}
}
