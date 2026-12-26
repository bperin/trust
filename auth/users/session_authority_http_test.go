package users

import (
	"encoding/json"
	"errors"
	"net/http"
	"slices"
	"testing"
	"time"

	"github.com/bperin/trust/authority"
	"github.com/bperin/trust/crypto/ed25519"
)

func requestAuthority(t *testing.T, serverURL, token string) authHTTPResult {
	t.Helper()
	return doAuthRequest(t, http.MethodPost, serverURL+"/api/auth/authority", token, "")
}

func decodeAuthorityResponse(t *testing.T, res authHTTPResult) AuthorityChain {
	t.Helper()
	var payload AuthorityResponse
	if err := json.Unmarshal(res.Body, &payload); err != nil {
		t.Fatalf("decode authority response: %v", err)
	}
	if payload.Authority.Root == nil || payload.Authority.Leaf == nil {
		t.Fatalf("authority response = %s, want root and leaf", res.Body)
	}
	return payload.Authority
}

func putRole(t *testing.T, fx *authFixture, name string, capabilities []string) {
	t.Helper()
	res := doAuthRequest(t, http.MethodPut, fx.server.URL+"/api/roles/"+name, fx.adminToken,
		mustJSON(t, UpsertRoleRequest{Admin: "admin", Capabilities: capabilities}))
	if res.Status != http.StatusOK {
		t.Fatalf("PUT /api/roles/%s status = %d, want 200: %s", name, res.Status, res.Body)
	}
}

func assertAuthorityRequiresBearer(t *testing.T, fx *authFixture) {
	t.Helper()
	unauth := requestAuthority(t, fx.server.URL, "")
	if unauth.Status != http.StatusUnauthorized {
		t.Fatalf("POST /api/auth/authority without bearer status = %d, want 401: %s", unauth.Status, unauth.Body)
	}
	if got := unauth.Header.Get("WWW-Authenticate"); got != "Bearer" {
		t.Errorf("unauthenticated WWW-Authenticate = %q, want Bearer", got)
	}
	bad := requestAuthority(t, fx.server.URL, "not-a-jwt")
	if bad.Status != http.StatusUnauthorized {
		t.Fatalf("POST /api/auth/authority with invalid bearer status = %d, want 401", bad.Status)
	}
}

func requestViewerAuthority(t *testing.T, fx *authFixture) AuthorityChain {
	t.Helper()
	first := requestAuthority(t, fx.server.URL, fx.viewerToken)
	if first.Status != http.StatusOK {
		t.Fatalf("POST /api/auth/authority status = %d, want 200: %s", first.Status, first.Body)
	}
	if got := first.Header.Get("Cache-Control"); got != "no-store" {
		t.Errorf("authority Cache-Control = %q, want no-store", got)
	}
	if got := first.Header.Get("Pragma"); got != "no-cache" {
		t.Errorf("authority Pragma = %q, want no-cache", got)
	}
	identity, err := fx.auth.signer.Verify(t.Context(), fx.viewerToken)
	if err != nil {
		t.Fatalf("verify viewer token: %v", err)
	}
	chain := decodeAuthorityResponse(t, first)
	assertRootFields(t, chain.Root)
	assertLeafBinding(t, chain, fx.viewer.ID, identity.ExpiresAt)
	assertLeafCaps(t, chain.Leaf, []authority.Capability{{Namespace: "series", Name: "read"}})
	assertAuthorityAccepted(t, fx.auth, chain, fx.viewer.ID)
	return chain
}

func assertAuthorityFresh(t *testing.T, fx *authFixture, first AuthorityChain) {
	t.Helper()
	second := requestAuthority(t, fx.server.URL, fx.viewerToken)
	if second.Status != http.StatusOK {
		t.Fatalf("second POST /api/auth/authority status = %d, want 200", second.Status)
	}
	secondChain := decodeAuthorityResponse(t, second)
	firstHash, err := authority.CanonicalHash(first.Leaf)
	if err != nil {
		t.Fatalf("CanonicalHash(first leaf): %v", err)
	}
	secondHash, err := authority.CanonicalHash(secondChain.Leaf)
	if err != nil {
		t.Fatalf("CanonicalHash(second leaf): %v", err)
	}
	if firstHash == secondHash {
		t.Error("two authority requests returned the same leaf, want freshly minted chains")
	}
}

func assertAdminAuthority(t *testing.T, fx *authFixture) {
	t.Helper()
	adminRes := requestAuthority(t, fx.server.URL, fx.adminToken)
	if adminRes.Status != http.StatusOK {
		t.Fatalf("admin POST /api/auth/authority status = %d, want 200: %s", adminRes.Status, adminRes.Body)
	}
	adminChain := decodeAuthorityResponse(t, adminRes)
	if adminChain.Leaf.Subject != fx.admin.ID {
		t.Errorf("admin authority subject = %q, want %q", adminChain.Leaf.Subject, fx.admin.ID)
	}
	if !slices.Contains(adminChain.Leaf.Capabilities, authority.Capability{Namespace: "users", Name: "read"}) {
		t.Errorf("admin authority capabilities = %v, want users:read", adminChain.Leaf.Capabilities)
	}
	assertAuthorityAccepted(t, fx.auth, adminChain, fx.admin.ID)
}

func assertAuthorityOperation(t *testing.T, fx *authFixture) {
	t.Helper()
	doc := loadServedOpenAPI(t, fx.server.URL)
	op, ok := doc.Paths["/api/auth/authority"]["post"]
	if !ok {
		t.Fatal("served OpenAPI has no POST /api/auth/authority operation")
	}
	if op.OperationID != "getAuthority" {
		t.Errorf("authority operationId = %q, want getAuthority", op.OperationID)
	}
	scopes, declared := bearerScopes(op)
	if !declared {
		t.Error("authority operation has no bearer security requirement")
	}
	if len(scopes) != 0 {
		t.Errorf("authority bearer scopes = %v, want none (bearer only)", scopes)
	}
}

func TestAuthorityEndpoint(t *testing.T) {
	fx := openAuthFixture(t)
	assertAuthorityRequiresBearer(t, fx)
	first := requestViewerAuthority(t, fx)
	assertAuthorityFresh(t, fx, first)
	assertAdminAuthority(t, fx)
	assertAuthorityOperation(t, fx)
}

func TestVerifyAuthorityFollowsLiveRoleChanges(t *testing.T) {
	fx := openAuthFixture(t)
	ctx := t.Context()
	adminChain := mustLoginChain(t, fx.auth, fx.admin.Email)
	oldViewer := mustLoginChain(t, fx.auth, fx.viewer.Email)
	if err := fx.auth.VerifyAuthority(ctx, oldViewer, fx.viewer.ID, time.Now()); err != nil {
		t.Fatalf("baseline viewer authority = %v, want nil", err)
	}

	putRole(t, fx, "viewer", []string{"writer:write"})
	if err := fx.auth.VerifyAuthority(ctx, oldViewer, fx.viewer.ID, time.Now()); !errors.Is(err, ErrAuthorityInvalid) {
		t.Errorf("old viewer authority after role change = %v, want ErrAuthorityInvalid", err)
	}
	newViewer := mustLoginChain(t, fx.auth, fx.viewer.Email)
	assertLeafCaps(t, newViewer.Leaf, []authority.Capability{{Namespace: "writer", Name: "write"}})
	assertAuthorityAccepted(t, fx.auth, newViewer, fx.viewer.ID)

	if err := fx.auth.VerifyAuthority(ctx, adminChain, fx.admin.ID, time.Now()); err != nil {
		t.Errorf("unchanged admin authority after root reload = %v, want nil", err)
	}

	putRole(t, fx, "viewer", []string{})
	if err := fx.auth.VerifyAuthority(ctx, newViewer, fx.viewer.ID, time.Now()); !errors.Is(err, ErrAuthorityInvalid) {
		t.Errorf("previous viewer authority after cap removal = %v, want ErrAuthorityInvalid", err)
	}
	emptyViewer := mustLoginChain(t, fx.auth, fx.viewer.Email)
	if len(emptyViewer.Leaf.Capabilities) != 0 {
		t.Errorf("viewer leaf capabilities after removal = %v, want empty", emptyViewer.Leaf.Capabilities)
	}
	assertAuthorityAccepted(t, fx.auth, emptyViewer, fx.viewer.ID)
}

func TestAuthorityWildcardRoles(t *testing.T) {
	fx := openAuthFixture(t)
	ctx := t.Context()

	putRole(t, fx, "wild", []string{"series:*"})
	wildUser := mustCreateUser(t, fx.env.store, CreateUserParams{
		Email: "wild@example.test", PasswordHash: mustHashPassword(t, authTestPassword), Role: "wild",
	})
	nsChain := mustLoginChain(t, fx.auth, wildUser.Email)
	nsCap := authority.Capability{Namespace: "series", Name: "*"}
	assertLeafCaps(t, nsChain.Leaf, []authority.Capability{nsCap})
	if !slices.Contains(nsChain.Root.Capabilities, nsCap) {
		t.Errorf("root capabilities = %v, want namespace wildcard %v", nsChain.Root.Capabilities, nsCap)
	}
	assertAuthorityAccepted(t, fx.auth, nsChain, wildUser.ID)

	putRole(t, fx, "wild", []string{"*"})
	bareChain := mustLoginChain(t, fx.auth, wildUser.Email)
	bareCap := authority.Capability{Namespace: "*", Name: "*"}
	assertLeafCaps(t, bareChain.Leaf, []authority.Capability{bareCap})
	if !slices.Contains(bareChain.Root.Capabilities, bareCap) {
		t.Errorf("root capabilities = %v, want bare wildcard %v", bareChain.Root.Capabilities, bareCap)
	}
	assertAuthorityAccepted(t, fx.auth, bareChain, wildUser.ID)
	if err := fx.auth.VerifyAuthority(ctx, nsChain, wildUser.ID, time.Now()); err != nil {
		t.Errorf("namespace wildcard authority after upgrade to bare wildcard = %v, want nil", err)
	}

	putRole(t, fx, "wild", []string{})
	if err := fx.auth.VerifyAuthority(ctx, bareChain, wildUser.ID, time.Now()); !errors.Is(err, ErrAuthorityInvalid) {
		t.Errorf("bare wildcard authority after cap removal = %v, want ErrAuthorityInvalid", err)
	}
	emptyChain := mustLoginChain(t, fx.auth, wildUser.Email)
	if len(emptyChain.Leaf.Capabilities) != 0 {
		t.Errorf("wild role leaf capabilities after removal = %v, want empty", emptyChain.Leaf.Capabilities)
	}
	assertAuthorityAccepted(t, fx.auth, emptyChain, wildUser.ID)
}

// authorityTestConfig builds an AuthConfig whose optional secrets are omitted
// when the string is empty, selecting the corresponding derivation branch.
func authorityTestConfig(secret, authoritySecret string) AuthConfig {
	out := AuthConfig{TTL: time.Hour}
	if secret != "" {
		out.Secret = []byte(secret)
	}
	if authoritySecret != "" {
		out.AuthoritySecret = []byte(authoritySecret)
	}
	return out
}

func rootPublicKey(t *testing.T, env *testEnv, config AuthConfig) *ed25519.PublicKey {
	t.Helper()
	auth, err := NewAuth(t.Context(), env.store, config)
	if err != nil {
		t.Fatalf("NewAuth: %v", err)
	}
	pub, ok := auth.AuthorityRootPublicKey().(*ed25519.PublicKey)
	if !ok || pub == nil {
		t.Fatalf("AuthorityRootPublicKey() = %T, want *ed25519.PublicKey", auth.AuthorityRootPublicKey())
	}
	return pub
}

func assertSameRootKey(t *testing.T, label string, a, b *ed25519.PublicKey) {
	t.Helper()
	if !a.Equal(b) {
		t.Errorf("%s: root keys differ, want equal", label)
	}
}

func assertDifferentRootKey(t *testing.T, label string, a, b *ed25519.PublicKey) {
	t.Helper()
	if a.Equal(b) {
		t.Errorf("%s: root keys are equal, want distinct", label)
	}
}

func TestAuthorityRootKeyDerivation(t *testing.T) {
	env := openTestEnv(t)
	shared := rootPublicKey(t, env, authorityTestConfig("jwt-a", "root-shared"))
	assertSameRootKey(t, "same AuthoritySecret with different JWT secret", shared,
		rootPublicKey(t, env, authorityTestConfig("jwt-b", "root-shared")))
	assertDifferentRootKey(t, "different AuthoritySecret", shared,
		rootPublicKey(t, env, authorityTestConfig("jwt-a", "root-other")))

	derived := rootPublicKey(t, env, authorityTestConfig("jwt-shared", ""))
	assertSameRootKey(t, "same Secret", derived,
		rootPublicKey(t, env, authorityTestConfig("jwt-shared", "")))
	assertDifferentRootKey(t, "different Secret", derived,
		rootPublicKey(t, env, authorityTestConfig("jwt-other", "")))

	ephemeralA := rootPublicKey(t, env, authorityTestConfig("", ""))
	assertDifferentRootKey(t, "two ephemeral roots", ephemeralA,
		rootPublicKey(t, env, authorityTestConfig("", "")))
	assertDifferentRootKey(t, "ephemeral versus Secret-derived", ephemeralA, derived)
}

func TestAuthorityChainPortableAcrossAuthInstances(t *testing.T) {
	env := openTestEnv(t)
	viewer := mustCreateUser(t, env.store, CreateUserParams{
		Email: "viewer@example.test", PasswordHash: mustHashPassword(t, authTestPassword), Role: "admin",
	})
	authA, err := NewAuth(t.Context(), env.store, authorityTestConfig("jwt-a", "root-shared"))
	if err != nil {
		t.Fatalf("NewAuth(authA): %v", err)
	}
	authB, err := NewAuth(t.Context(), env.store, authorityTestConfig("jwt-b", "root-shared"))
	if err != nil {
		t.Fatalf("NewAuth(authB): %v", err)
	}
	result, err := authA.Login(t.Context(), viewer.Email, authTestPassword)
	if err != nil {
		t.Fatalf("Login: %v", err)
	}
	if result.Authority == nil {
		t.Fatal("Login authority = nil")
	}
	if err := authB.VerifyAuthority(t.Context(), *result.Authority, viewer.ID, time.Now()); err != nil {
		t.Errorf("VerifyAuthority under another Auth with the same AuthoritySecret = %v, want nil", err)
	}
}

func TestAuthorityRootRebuildsOnRoleReload(t *testing.T) {
	env := openTestEnv(t)
	ctx := t.Context()
	mustUpsertRole(t, env.store, "viewer", "admin", []string{"series:read"})
	hash := mustHashPassword(t, authTestPassword)
	viewer := mustCreateUser(t, env.store, CreateUserParams{
		Email: "viewer@example.test", PasswordHash: hash, Role: "viewer",
	})
	auth, err := NewAuth(ctx, env.store, testAuthConfig())
	if err != nil {
		t.Fatalf("NewAuth: %v", err)
	}
	oldChain := mustLoginChain(t, auth, viewer.Email)
	auditCap := authority.Capability{Namespace: "audit", Name: "read"}
	if slices.Contains(oldChain.Root.Capabilities, auditCap) {
		t.Fatal("root before reload already contains audit:read")
	}

	mustUpsertRole(t, env.store, "auditor", "admin", []string{"audit:read"})
	if err := auth.ReloadRoles(ctx); err != nil {
		t.Fatalf("ReloadRoles: %v", err)
	}
	auditor := mustCreateUser(t, env.store, CreateUserParams{
		Email: "auditor@example.test", PasswordHash: hash, Role: "auditor",
	})
	auditorChain := mustLoginChain(t, auth, auditor.Email)
	if !slices.Contains(auditorChain.Root.Capabilities, auditCap) {
		t.Errorf("rebuilt root capabilities = %v, want audit:read", auditorChain.Root.Capabilities)
	}
	assertLeafCaps(t, auditorChain.Leaf, []authority.Capability{auditCap})
	assertAuthorityAccepted(t, auth, auditorChain, auditor.ID)
	if err := auth.VerifyAuthority(ctx, oldChain, viewer.ID, time.Now()); err != nil {
		t.Errorf("viewer authority after unrelated role reload = %v, want nil", err)
	}
}
