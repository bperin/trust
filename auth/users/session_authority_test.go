package users

import (
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/bperin/trust/authority"
	"github.com/bperin/trust/crypto/ed25519"
	"github.com/bperin/trust/delegation"
	"github.com/bperin/trust/signature"
)

// mustLoginAuthority logs in and returns the result together with its minted chain.
func mustLoginAuthority(t *testing.T, auth *Auth, email, password string) (LoginResult, AuthorityChain) {
	t.Helper()
	result, err := auth.Login(t.Context(), email, password)
	if err != nil {
		t.Fatalf("Login(%q): %v", email, err)
	}
	if result.Authority == nil {
		t.Fatalf("Login(%q) authority = nil", email)
	}
	return result, *result.Authority
}

// mustLoginChain logs in with the fixture password and returns only the chain.
func mustLoginChain(t *testing.T, auth *Auth, email string) AuthorityChain {
	t.Helper()
	_, chain := mustLoginAuthority(t, auth, email, authTestPassword)
	return chain
}

func cloneAuthority(t *testing.T, value *authority.Authority) *authority.Authority {
	t.Helper()
	raw, err := json.Marshal(value)
	if err != nil {
		t.Fatalf("marshal authority: %v", err)
	}
	var out authority.Authority
	if err := json.Unmarshal(raw, &out); err != nil {
		t.Fatalf("unmarshal authority: %v", err)
	}
	return &out
}

func cloneAuthorityChain(t *testing.T, chain AuthorityChain) AuthorityChain {
	t.Helper()
	out := AuthorityChain{}
	if chain.Root != nil {
		out.Root = cloneAuthority(t, chain.Root)
	}
	if chain.Leaf != nil {
		out.Leaf = cloneAuthority(t, chain.Leaf)
	}
	return out
}

// wantRootCapabilities is the union of the openAuthFixture roles' capabilities
// (admin, viewer, writer) plus CapabilityDelegate, in canonical order.
func wantRootCapabilities() []authority.Capability {
	return []authority.Capability{
		{Namespace: "correlations", Name: "read"},
		{Namespace: "search", Name: "read"},
		{Namespace: "series", Name: "read"},
		{Namespace: "trust", Name: "delegate"},
		{Namespace: "users", Name: "read"},
		{Namespace: "writer", Name: "write"},
	}
}

func assertRootFields(t *testing.T, root *authority.Authority) {
	t.Helper()
	if root == nil {
		t.Fatal("root authority is nil")
	}
	if root.Subject != authorityRootSubject {
		t.Errorf("root subject = %q, want %q", root.Subject, authorityRootSubject)
	}
	if root.Parent != nil {
		t.Errorf("root parent = %q, want nil (self-asserted)", *root.Parent)
	}
	if root.Status != authority.StatusActive {
		t.Errorf("root status = %v, want %v", root.Status, authority.StatusActive)
	}
	if root.Proof.KeyID != authorityRootKeyID {
		t.Errorf("root proof keyId = %q, want %q", root.Proof.KeyID, authorityRootKeyID)
	}
	if root.Proof.Algorithm != signature.AlgorithmEdDSA {
		t.Errorf("root proof algorithm = %v, want %v", root.Proof.Algorithm, signature.AlgorithmEdDSA)
	}
}

func assertRootCapabilities(t *testing.T, root *authority.Authority, want []authority.Capability) {
	t.Helper()
	if !reflect.DeepEqual(root.Scope, authority.Scope{}) {
		t.Errorf("root scope = %+v, want unrestricted zero scope", root.Scope)
	}
	if !slices.Equal(root.Capabilities, want) {
		t.Errorf("root capabilities = %v, want %v", root.Capabilities, want)
	}
}

func assertRootConstraints(t *testing.T, root *authority.Authority) {
	t.Helper()
	if root.DelegationConstraints.MaxDepth == nil {
		t.Fatal("root MaxDepth = nil, want 3")
	}
	if got := *root.DelegationConstraints.MaxDepth; got != authorityRootMaxDepth {
		t.Errorf("root MaxDepth = %d, want %d", got, authorityRootMaxDepth)
	}
}

func assertRootValidity(t *testing.T, root *authority.Authority, now time.Time) {
	t.Helper()
	if root.Validity.NotBefore.After(now) {
		t.Errorf("root NotBefore = %v, want at or before %v", root.Validity.NotBefore, now)
	}
	if elapsed := now.Sub(root.Validity.NotBefore); elapsed > 5*time.Minute {
		t.Errorf("root NotBefore = %v, want about %v before %v", root.Validity.NotBefore, authorityRootBackdate, now)
	}
	if root.Validity.NotAfter.Before(now.Add(authorityRootLifetime - time.Hour)) {
		t.Errorf("root NotAfter = %v, want about %v ahead", root.Validity.NotAfter, authorityRootLifetime)
	}
}

func assertRootProof(t *testing.T, auth *Auth, root *authority.Authority) {
	t.Helper()
	pub := auth.AuthorityRootPublicKey()
	if pub == nil {
		t.Fatal("AuthorityRootPublicKey() = nil")
	}
	if _, ok := pub.(*ed25519.PublicKey); !ok {
		t.Fatalf("AuthorityRootPublicKey() = %T, want *ed25519.PublicKey", pub)
	}
	if err := authority.VerifyAuthorityProof(root, pub); err != nil {
		t.Errorf("VerifyAuthorityProof(root) = %v, want nil", err)
	}
}

// assertLeafBinding checks leaf subject, parent hash, validity window, and depth.
func assertLeafBinding(t *testing.T, chain AuthorityChain, subject string, expiresAt time.Time) {
	t.Helper()
	leaf := chain.Leaf
	if leaf == nil {
		t.Fatal("leaf authority is nil")
	}
	if leaf.Subject != subject {
		t.Errorf("leaf subject = %q, want %q", leaf.Subject, subject)
	}
	if leaf.Status != authority.StatusActive {
		t.Errorf("leaf status = %v, want %v", leaf.Status, authority.StatusActive)
	}
	rootHash, err := authority.CanonicalHash(chain.Root)
	if err != nil {
		t.Fatalf("CanonicalHash(root): %v", err)
	}
	if leaf.Parent == nil {
		t.Fatal("leaf parent = nil, want the root hash")
	}
	if want := hex.EncodeToString(rootHash[:]); *leaf.Parent != want {
		t.Errorf("leaf parent = %q, want root hash %q", *leaf.Parent, want)
	}
	if !leaf.Validity.NotAfter.Equal(expiresAt) {
		t.Errorf("leaf NotAfter = %v, want token expiry %v", leaf.Validity.NotAfter, expiresAt)
	}
	if leaf.Validity.NotBefore.After(expiresAt) {
		t.Errorf("leaf NotBefore = %v, want at or before NotAfter %v", leaf.Validity.NotBefore, expiresAt)
	}
	assertLeafDepth(t, leaf)
}

func assertLeafDepth(t *testing.T, leaf *authority.Authority) {
	t.Helper()
	if leaf.DelegationConstraints.MaxDepth == nil {
		t.Fatal("leaf MaxDepth = nil, want 0")
	}
	if got := *leaf.DelegationConstraints.MaxDepth; got != 0 {
		t.Errorf("leaf MaxDepth = %d, want 0", got)
	}
}

func assertLeafCaps(t *testing.T, leaf *authority.Authority, want []authority.Capability) {
	t.Helper()
	if !slices.Equal(leaf.Capabilities, want) {
		t.Errorf("leaf capabilities = %v, want %v", leaf.Capabilities, want)
	}
}

func assertAuthorityAccepted(t *testing.T, auth *Auth, chain AuthorityChain, subject string) {
	t.Helper()
	if err := auth.VerifyAuthority(t.Context(), chain, subject, time.Now()); err != nil {
		t.Errorf("VerifyAuthority(%s) = %v, want nil", subject, err)
	}
	if err := delegation.VerifySubset(chain.Leaf, chain.Root); err != nil {
		t.Errorf("VerifySubset(leaf, root) = %v, want nil", err)
	}
}

func assertSharedRoot(t *testing.T, roots ...*authority.Authority) {
	t.Helper()
	if len(roots) == 0 {
		t.Fatal("no roots to compare")
	}
	want, err := authority.CanonicalHash(roots[0])
	if err != nil {
		t.Fatalf("CanonicalHash(roots[0]): %v", err)
	}
	for i, root := range roots[1:] {
		got, err := authority.CanonicalHash(root)
		if err != nil {
			t.Fatalf("CanonicalHash(roots[%d]): %v", i+1, err)
		}
		if got != want {
			t.Errorf("root %d hash = %x, want shared root hash %x", i+1, got, want)
		}
	}
}

func assertDistinctLeaves(t *testing.T, leaves ...*authority.Authority) {
	t.Helper()
	seen := make(map[[32]byte]int, len(leaves))
	for i, leaf := range leaves {
		hash, err := authority.CanonicalHash(leaf)
		if err != nil {
			t.Fatalf("CanonicalHash(leaves[%d]): %v", i, err)
		}
		if prev, ok := seen[hash]; ok {
			t.Errorf("leaves %d and %d share canonical hash %x, want distinct per user", prev, i, hash)
		}
		seen[hash] = i
	}
}

func flipAuthoritySignature(auth *authority.Authority) {
	if len(auth.Proof.Signature) > 0 {
		auth.Proof.Signature[0] ^= 0xff
	}
}

func TestLoginResponseAuthorityChain(t *testing.T) {
	fx := openAuthFixture(t)
	res := doAuthRequest(t, http.MethodPost, fx.server.URL+"/api/auth/login", "",
		mustJSON(t, LoginRequest{Email: fx.viewer.Email, Password: authTestPassword}))
	if res.Status != http.StatusOK {
		t.Fatalf("POST /api/auth/login status = %d, want 200: %s", res.Status, res.Body)
	}
	var payload LoginResponse
	if err := json.Unmarshal(res.Body, &payload); err != nil {
		t.Fatalf("decode login response: %v", err)
	}
	if payload.Authority == nil {
		t.Fatal("login response authority = nil")
	}
	chain := *payload.Authority
	if chain.Root == nil || chain.Leaf == nil {
		t.Fatalf("login authority = %+v, want root and leaf", chain)
	}
	now := time.Now()
	assertRootFields(t, chain.Root)
	assertRootCapabilities(t, chain.Root, wantRootCapabilities())
	assertRootConstraints(t, chain.Root)
	assertRootValidity(t, chain.Root, now)
	assertRootProof(t, fx.auth, chain.Root)
	assertLeafBinding(t, chain, fx.viewer.ID, payload.ExpiresAt)
	assertLeafCaps(t, chain.Leaf, []authority.Capability{{Namespace: "series", Name: "read"}})
	assertAuthorityAccepted(t, fx.auth, chain, fx.viewer.ID)
	if !payload.ExpiresAt.After(now) {
		t.Errorf("login expiresAt = %v, want after %v", payload.ExpiresAt, now)
	}
	identity, err := fx.auth.signer.Verify(t.Context(), payload.Token)
	if err != nil {
		t.Fatalf("verify login JWT: %v", err)
	}
	if identity.Subject != fx.viewer.ID {
		t.Errorf("JWT subject = %q, want %q", identity.Subject, fx.viewer.ID)
	}
}

func TestAuthorityChainPerUser(t *testing.T) {
	fx := openAuthFixture(t)
	adminChain := mustLoginChain(t, fx.auth, fx.admin.Email)
	viewerChain := mustLoginChain(t, fx.auth, fx.viewer.Email)
	writerChain := mustLoginChain(t, fx.auth, fx.writer.Email)

	adminCaps := []authority.Capability{
		{Namespace: "correlations", Name: "read"},
		{Namespace: "search", Name: "read"},
		{Namespace: "series", Name: "read"},
		{Namespace: "users", Name: "read"},
		{Namespace: "writer", Name: "write"},
	}
	cases := []struct {
		name    string
		chain   AuthorityChain
		subject string
		caps    []authority.Capability
	}{
		{"admin", adminChain, fx.admin.ID, adminCaps},
		{"viewer", viewerChain, fx.viewer.ID, []authority.Capability{{Namespace: "series", Name: "read"}}},
		{"writer", writerChain, fx.writer.ID, []authority.Capability{{Namespace: "writer", Name: "write"}}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if tc.chain.Leaf.Subject != tc.subject {
				t.Errorf("leaf subject = %q, want %q", tc.chain.Leaf.Subject, tc.subject)
			}
			assertLeafCaps(t, tc.chain.Leaf, tc.caps)
			assertAuthorityAccepted(t, fx.auth, tc.chain, tc.subject)
		})
	}
	assertSharedRoot(t, adminChain.Root, viewerChain.Root, writerChain.Root)
	assertDistinctLeaves(t, adminChain.Leaf, viewerChain.Leaf, writerChain.Leaf)

	viewerAgain := mustLoginChain(t, fx.auth, fx.viewer.Email)
	first, err := authority.CanonicalHash(viewerChain.Leaf)
	if err != nil {
		t.Fatalf("CanonicalHash(first viewer leaf): %v", err)
	}
	second, err := authority.CanonicalHash(viewerAgain.Leaf)
	if err != nil {
		t.Fatalf("CanonicalHash(second viewer leaf): %v", err)
	}
	if first == second {
		t.Error("a fresh login returned an identical leaf authority, want a newly minted window")
	}
}

func TestVerifyAuthorityRejectsTamperedChain(t *testing.T) {
	fx := openAuthFixture(t)
	base := mustLoginChain(t, fx.auth, fx.viewer.Email)
	writerChain := mustLoginChain(t, fx.auth, fx.writer.Email)
	otherAuth, err := NewAuth(t.Context(), fx.env.store, AuthConfig{
		Secret: []byte("another-jwt-secret"), TTL: time.Hour,
		Issuer: DefaultIssuer, Audience: DefaultAudience,
	})
	if err != nil {
		t.Fatalf("NewAuth(other): %v", err)
	}
	otherChain := mustLoginChain(t, otherAuth, fx.viewer.Email)
	rootSigner := fx.auth.authoritySigner

	if err := fx.auth.VerifyAuthority(t.Context(), base, fx.viewer.ID, time.Now()); err != nil {
		t.Fatalf("baseline VerifyAuthority = %v, want nil", err)
	}

	cases := []struct {
		name      string
		mutate    func(t *testing.T, chain *AuthorityChain)
		subject   string
		wantCause error
	}{
		{
			name: "tampered leaf capabilities",
			mutate: func(_ *testing.T, chain *AuthorityChain) {
				chain.Leaf.Capabilities = append(chain.Leaf.Capabilities, authority.Capability{Namespace: "zeta", Name: "read"})
			},
			subject:   fx.viewer.ID,
			wantCause: authority.ErrTamperedAuthority,
		},
		{
			name: "tampered leaf subject",
			mutate: func(_ *testing.T, chain *AuthorityChain) {
				chain.Leaf.Subject = fx.writer.ID
			},
			subject:   fx.viewer.ID,
			wantCause: authority.ErrTamperedAuthority,
		},
		{
			name: "tampered leaf proof signature",
			mutate: func(_ *testing.T, chain *AuthorityChain) {
				flipAuthoritySignature(chain.Leaf)
			},
			subject:   fx.viewer.ID,
			wantCause: authority.ErrTamperedAuthority,
		},
		{
			name: "tampered root validity",
			mutate: func(_ *testing.T, chain *AuthorityChain) {
				chain.Root.Validity.NotAfter = chain.Root.Validity.NotAfter.Add(time.Hour)
			},
			subject:   fx.viewer.ID,
			wantCause: authority.ErrTamperedAuthority,
		},
		{
			name: "tampered root proof signature",
			mutate: func(_ *testing.T, chain *AuthorityChain) {
				flipAuthoritySignature(chain.Root)
			},
			subject:   fx.viewer.ID,
			wantCause: authority.ErrTamperedAuthority,
		},
		{
			name: "swapped leaf from another user",
			mutate: func(t *testing.T, chain *AuthorityChain) {
				chain.Leaf = cloneAuthority(t, writerChain.Leaf)
			},
			subject: fx.viewer.ID,
		},
		{
			name:    "wrong subject argument",
			subject: fx.admin.ID,
		},
		{
			name: "leaf signed by another org root",
			mutate: func(_ *testing.T, chain *AuthorityChain) {
				*chain = otherChain
			},
			subject:   fx.viewer.ID,
			wantCause: authority.ErrTamperedAuthority,
		},
		{
			name: "nil root",
			mutate: func(_ *testing.T, chain *AuthorityChain) {
				chain.Root = nil
			},
			subject: fx.viewer.ID,
		},
		{
			name: "nil leaf",
			mutate: func(_ *testing.T, chain *AuthorityChain) {
				chain.Leaf = nil
			},
			subject: fx.viewer.ID,
		},
		{
			name: "root replaced by a leaf",
			mutate: func(t *testing.T, chain *AuthorityChain) {
				chain.Root = cloneAuthority(t, chain.Leaf)
			},
			subject: fx.viewer.ID,
		},
		{
			name: "escalated leaf re-signed by root key",
			mutate: func(t *testing.T, chain *AuthorityChain) {
				chain.Leaf.Capabilities = append(chain.Leaf.Capabilities, authority.Capability{Namespace: "zeta", Name: "read"})
				if err := authority.SignAuthority(t.Context(), chain.Leaf, rootSigner, authorityRootKeyID); err != nil {
					t.Fatalf("re-sign escalated leaf: %v", err)
				}
			},
			subject:   fx.viewer.ID,
			wantCause: delegation.ErrCapabilityEscalation,
		},
		{
			name: "mismatched leaf parent re-signed by root key",
			mutate: func(t *testing.T, chain *AuthorityChain) {
				bogus := strings.Repeat("ab", 32)
				chain.Leaf.Parent = &bogus
				if err := authority.SignAuthority(t.Context(), chain.Leaf, rootSigner, authorityRootKeyID); err != nil {
					t.Fatalf("re-sign parent-mismatch leaf: %v", err)
				}
			},
			subject: fx.viewer.ID,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			chain := cloneAuthorityChain(t, base)
			if tc.mutate != nil {
				tc.mutate(t, &chain)
			}
			err := fx.auth.VerifyAuthority(t.Context(), chain, tc.subject, time.Now())
			if !errors.Is(err, ErrAuthorityInvalid) {
				t.Fatalf("VerifyAuthority(%s) error = %v, want ErrAuthorityInvalid", tc.name, err)
			}
			if tc.wantCause != nil && !errors.Is(err, tc.wantCause) {
				t.Errorf("VerifyAuthority(%s) error = %v, want cause %v", tc.name, err, tc.wantCause)
			}
		})
	}
}
