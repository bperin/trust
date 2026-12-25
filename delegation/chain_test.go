package delegation

import (
	"bytes"
	"crypto"
	"encoding/hex"
	"errors"
	"fmt"
	"testing"

	"github.com/bperin/trust/authority"
	"github.com/bperin/trust/crypto/ed25519"
	"github.com/bperin/trust/signature"
)

// check is one named got/want assertion evaluated by assertChecks.
type check struct {
	name string
	ok   bool
	got  any
	want any
}

// assertChecks reports every failed named check.
func assertChecks(t *testing.T, checks []check) {
	t.Helper()
	for _, c := range checks {
		if !c.ok {
			t.Errorf("%s = %v, want %v", c.name, c.got, c.want)
		}
	}
}

// derefRef returns *ref or "<nil>" when ref is nil.
func derefRef(ref *string) string {
	if ref == nil {
		return "<nil>"
	}
	return *ref
}

// testSigner returns a fresh Ed25519 signer and its public key.
func testSigner(t *testing.T) (signature.Signer, crypto.PublicKey) {
	t.Helper()
	priv, pub, err := ed25519.GenerateKey()
	if err != nil {
		t.Fatalf("ed25519.GenerateKey: got %v, want nil", err)
	}
	signer, err := signature.NewLocalSigner(priv)
	if err != nil {
		t.Fatalf("signature.NewLocalSigner: got %v, want nil", err)
	}
	return signer, pub
}

// sameTestPublicKey reports whether got and want are the same Ed25519 key.
func sameTestPublicKey(t *testing.T, got, want crypto.PublicKey) bool {
	t.Helper()
	gotKey, gotOK := got.(*ed25519.PublicKey)
	wantKey, wantOK := want.(*ed25519.PublicKey)
	if !gotOK || !wantOK {
		t.Fatalf("public keys = %T and %T, want two *ed25519.PublicKey", got, want)
	}
	return gotKey.Bytes() == wantKey.Bytes()
}

// testChainRoot returns a three-level root authority with MaxDepth 2.
func testChainRoot() *authority.Authority {
	root := testParent()
	root.Subject = "did:example:org-root"
	root.DelegationConstraints.MaxDepth = intPtr(2)
	return root
}

// testOpsSpec returns the operational authority spec below the root.
func testOpsSpec() DelegationSpec {
	return DelegationSpec{
		Subject:               "did:example:ops",
		Capabilities:          []authority.Capability{authority.CapabilityAttest, authority.CapabilityDelegate},
		Scope:                 validSpec().Scope,
		Validity:              validSpec().Validity,
		DelegationConstraints: authority.DelegationConstraints{MaxDepth: intPtr(1)},
	}
}

// testAgentSpec returns the agent authority spec below the operational authority.
func testAgentSpec() DelegationSpec {
	return DelegationSpec{
		Subject:               "did:example:agent",
		Capabilities:          []authority.Capability{authority.CapabilityAttest, authority.CapabilityDelegate},
		Scope:                 validSpec().Scope,
		Validity:              validSpec().Validity,
		DelegationConstraints: authority.DelegationConstraints{MaxDepth: intPtr(0)},
	}
}

// chainFixture holds a signed org-root -> operational -> agent chain.
type chainFixture struct {
	root       *authority.Authority
	chain      *Chain
	rootSigner signature.Signer
	rootPub    crypto.PublicKey
	opsPub     crypto.PublicKey
}

// newChainFixture builds a signed three-level chain with Ed25519 keys.
func newChainFixture(t *testing.T) *chainFixture {
	t.Helper()
	root := testChainRoot()
	rootSigner, rootPub := testSigner(t)
	if err := authority.SignAuthority(t.Context(), root, rootSigner, "root-key"); err != nil {
		t.Fatalf("SignAuthority(root): got %v, want nil", err)
	}
	opsSigner, opsPub := testSigner(t)
	chain := NewChain(root)
	if _, err := chain.Add(t.Context(), testOpsSpec(), rootSigner, "root-key"); err != nil {
		t.Fatalf("Chain.Add(operational): got %v, want nil", err)
	}
	if _, err := chain.Add(t.Context(), testAgentSpec(), opsSigner, "ops-key"); err != nil {
		t.Fatalf("Chain.Add(agent): got %v, want nil", err)
	}
	return &chainFixture{
		root:       root,
		chain:      chain,
		rootSigner: rootSigner,
		rootPub:    rootPub,
		opsPub:     opsPub,
	}
}

// TestDeriveSigned_SignsChildWithParentKey verifies the derived child is a subset, content-addressed to its parent, and signed by the supplied parent signer.
func TestDeriveSigned_SignsChildWithParentKey(t *testing.T) {
	t.Parallel()
	parent := testParent()
	parentSigner, parentPub := testSigner(t)
	if err := authority.SignAuthority(t.Context(), parent, parentSigner, "parent-key"); err != nil {
		t.Fatalf("SignAuthority(parent): got %v, want nil", err)
	}
	parentHash, err := authority.CanonicalHash(parent)
	if err != nil {
		t.Fatalf("CanonicalHash(parent): got %v, want nil", err)
	}
	beforeProof := parent.Proof
	wantParent := hex.EncodeToString(parentHash[:])

	child, err := DeriveSigned(t.Context(), parent, validSpec(), parentSigner, "parent-key")
	if err != nil {
		t.Fatalf("DeriveSigned: got %v, want nil", err)
	}
	if child.Parent == nil {
		t.Fatal("child.Parent = nil, want the parent's canonical hash")
	}
	assertChecks(t, []check{
		{name: "child.Subject", ok: child.Subject == validSpec().Subject, got: child.Subject, want: validSpec().Subject},
		{name: "child.Status", ok: child.Status == authority.StatusActive, got: child.Status, want: authority.StatusActive},
		{name: "child.Proof.KeyID", ok: child.Proof.KeyID == "parent-key", got: child.Proof.KeyID, want: "parent-key"},
		{name: "child.Proof.Algorithm", ok: child.Proof.Algorithm == signature.AlgorithmEdDSA, got: child.Proof.Algorithm, want: signature.AlgorithmEdDSA},
		{name: "len(child.Proof.Signature)", ok: len(child.Proof.Signature) > 0, got: len(child.Proof.Signature), want: "non-empty"},
		{name: "VerifyAuthorityProof(child, parentPub)", ok: authority.VerifyAuthorityProof(child, parentPub) == nil, got: authority.VerifyAuthorityProof(child, parentPub), want: nil},
		{name: "child.Parent", ok: *child.Parent == wantParent, got: *child.Parent, want: wantParent},
		{name: "VerifySubset(child, parent)", ok: VerifySubset(child, parent) == nil, got: VerifySubset(child, parent), want: nil},
		{name: "parent.Parent nil", ok: parent.Parent == nil, got: parent.Parent == nil, want: true},
		{name: "parent.Proof.KeyID unchanged", ok: parent.Proof.KeyID == beforeProof.KeyID, got: parent.Proof.KeyID, want: beforeProof.KeyID},
		{name: "parent.Proof.Signature unchanged", ok: bytes.Equal(parent.Proof.Signature, beforeProof.Signature), got: bytes.Equal(parent.Proof.Signature, beforeProof.Signature), want: true},
	})
}

// TestDeriveSigned_Rejects covers nil, non-delegable, and escalating parents/specs; no child is returned on error.
func TestDeriveSigned_Rejects(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name    string
		parent  func() *authority.Authority
		spec    func() DelegationSpec
		wantErr error
	}{
		{
			name:    "nil parent",
			parent:  func() *authority.Authority { return nil },
			spec:    validSpec,
			wantErr: authority.ErrNilAuthority,
		},
		{
			name: "parent lacks delegate capability",
			parent: func() *authority.Authority {
				p := testParent()
				p.Capabilities = []authority.Capability{authority.CapabilityAttest, authority.CapabilitySign}
				return p
			},
			spec:    validSpec,
			wantErr: ErrNoDelegationAuthority,
		},
		{
			name:   "capability escalation",
			parent: testParent,
			spec: func() DelegationSpec {
				s := validSpec()
				s.Capabilities = []authority.Capability{authority.CapabilityRevoke}
				return s
			},
			wantErr: ErrCapabilityEscalation,
		},
		{
			name:   "scope escalation",
			parent: testParent,
			spec: func() DelegationSpec {
				s := validSpec()
				s.Scope.Resources = []string{"doc:z"}
				return s
			},
			wantErr: ErrScopeEscalation,
		},
		{
			name:   "validity escalation",
			parent: testParent,
			spec: func() DelegationSpec {
				s := validSpec()
				s.Validity.NotAfter = testWindowEnd.AddDate(1, 0, 0)
				return s
			},
			wantErr: ErrValidityEscalation,
		},
		{
			name: "depth escalation",
			parent: func() *authority.Authority {
				p := testParent()
				p.DelegationConstraints.MaxDepth = intPtr(2)
				return p
			},
			spec:    validSpec,
			wantErr: ErrDepthEscalation,
		},
	}
	for _, tt := range tests {
		tt := tt
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			signer, _ := testSigner(t)
			child, err := DeriveSigned(t.Context(), tt.parent(), tt.spec(), signer, "parent-key")
			if got, want := errors.Is(err, tt.wantErr), true; got != want {
				t.Errorf("DeriveSigned error = %v, errors.Is(_, %v) = %v, want %v", err, tt.wantErr, got, want)
			}
			if got, want := child != nil, false; got != want {
				t.Errorf("DeriveSigned returned child = %v, want nil on error", child)
			}
		})
	}
}

// TestDeriveSigned_NilSigner verifies a nil signer returns an error and no child.
func TestDeriveSigned_NilSigner(t *testing.T) {
	t.Parallel()
	child, err := DeriveSigned(t.Context(), testParent(), validSpec(), nil, "parent-key")
	if got, want := err != nil, true; got != want {
		t.Errorf("DeriveSigned error = %v, want non-nil for nil signer", err)
	}
	if got, want := child != nil, false; got != want {
		t.Errorf("DeriveSigned returned child = %v, want nil", child)
	}
}

// TestChain_OrderAndKeys verifies Authorities and PublicKeys come back leaf-to-root and every hop proof verifies under its recorded key.
func TestChain_OrderAndKeys(t *testing.T) {
	t.Parallel()
	f := newChainFixture(t)
	authorities := f.chain.Authorities()
	if got, want := len(authorities), 3; got != want {
		t.Fatalf("len(Authorities()) = %d, want %d", got, want)
	}
	keys := f.chain.PublicKeys()
	if got, want := len(keys), len(authorities); got != want {
		t.Fatalf("len(PublicKeys()) = %d, want %d", got, want)
	}
	wantSubjects := []string{testAgentSpec().Subject, testOpsSpec().Subject, f.root.Subject}
	wantKeys := []crypto.PublicKey{f.opsPub, f.rootPub, f.rootPub}
	checks := []check{
		{name: "Leaf()", ok: f.chain.Leaf() == authorities[0], got: f.chain.Leaf(), want: authorities[0]},
		{name: "root.Parent nil", ok: authorities[2].Parent == nil, got: authorities[2].Parent == nil, want: true},
	}
	for i, want := range wantSubjects {
		checks = append(checks,
			check{name: fmt.Sprintf("Authorities()[%d].Subject", i), ok: authorities[i].Subject == want, got: authorities[i].Subject, want: want},
			check{name: fmt.Sprintf("PublicKeys()[%d] matches", i), ok: sameTestPublicKey(t, keys[i], wantKeys[i]), got: keys[i], want: wantKeys[i]},
			check{name: fmt.Sprintf("VerifyAuthorityProof(hop %d)", i), ok: authority.VerifyAuthorityProof(authorities[i], keys[i]) == nil, got: authority.VerifyAuthorityProof(authorities[i], keys[i]), want: nil},
		)
	}
	for i := 0; i+1 < len(authorities); i++ {
		ph, err := authority.CanonicalHash(authorities[i+1])
		if err != nil {
			t.Fatalf("CanonicalHash(Authorities()[%d]): got %v, want nil", i+1, err)
		}
		if authorities[i].Parent == nil {
			t.Fatalf("Authorities()[%d].Parent = nil, want parent hash", i)
		}
		wantParent := hex.EncodeToString(ph[:])
		checks = append(checks, check{name: fmt.Sprintf("Authorities()[%d].Parent", i), ok: *authorities[i].Parent == wantParent, got: *authorities[i].Parent, want: wantParent})
	}
	assertChecks(t, checks)
}

// TestChain_AddRejectsEscalationWithoutMutation verifies a rejected Add leaves the chain and leaf untouched.
func TestChain_AddRejectsEscalationWithoutMutation(t *testing.T) {
	t.Parallel()
	f := newChainFixture(t)
	before := f.chain.Authorities()
	beforeLeaf := f.chain.Leaf()
	badSpec := testAgentSpec()
	badSpec.Capabilities = []authority.Capability{authority.CapabilityRevoke, authority.CapabilitySign}
	signer, _ := testSigner(t)

	child, err := f.chain.Add(t.Context(), badSpec, signer, "ops-key")
	if got, want := errors.Is(err, ErrCapabilityEscalation), true; got != want {
		t.Errorf("Chain.Add error = %v, errors.Is(_, ErrCapabilityEscalation) = %v, want %v", err, got, want)
	}
	if got, want := child != nil, false; got != want {
		t.Errorf("Chain.Add returned child = %v, want nil on error", child)
	}
	if got, want := len(f.chain.Authorities()), len(before); got != want {
		t.Errorf("len(Authorities()) after failed Add = %d, want %d", got, want)
	}
	if got, want := f.chain.Leaf(), beforeLeaf; got != want {
		t.Errorf("Leaf() after failed Add = %p, want %p", got, want)
	}
}

// TestChain_AddRejectsDepthOverrun verifies a child whose MaxDepth is not strictly below the parent's is rejected.
func TestChain_AddRejectsDepthOverrun(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name     string
		maxDepth *int
	}{
		{name: "max depth equal to parent bound", maxDepth: intPtr(2)},
		{name: "max depth above parent bound", maxDepth: intPtr(3)},
		{name: "unbounded max depth under bounded parent", maxDepth: nil},
	}
	for _, tt := range tests {
		tt := tt
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			rootSigner, _ := testSigner(t)
			chain := NewChain(testChainRoot())
			spec := testOpsSpec()
			spec.DelegationConstraints.MaxDepth = tt.maxDepth
			child, err := chain.Add(t.Context(), spec, rootSigner, "root-key")
			if got, want := errors.Is(err, ErrDepthEscalation), true; got != want {
				t.Errorf("Chain.Add error = %v, errors.Is(_, ErrDepthEscalation) = %v, want %v", err, got, want)
			}
			if got, want := child != nil, false; got != want {
				t.Errorf("Chain.Add returned child = %v, want nil on error", child)
			}
			if got, want := len(chain.Authorities()), 1; got != want {
				t.Errorf("len(Authorities()) after depth rejection = %d, want %d", got, want)
			}
		})
	}
}

// TestChain_MaxDepthStopsGrandchild verifies an agent with MaxDepth 0 cannot delegate a fourth hop.
func TestChain_MaxDepthStopsGrandchild(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name     string
		maxDepth *int
	}{
		{name: "child declares max depth zero", maxDepth: intPtr(0)},
		{name: "child declares unbounded depth", maxDepth: nil},
	}
	for _, tt := range tests {
		tt := tt
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			f := newChainFixture(t)
			beforeLeaf := f.chain.Leaf()
			deepSpec := testAgentSpec()
			deepSpec.Subject = "did:example:sub-agent"
			deepSpec.DelegationConstraints.MaxDepth = tt.maxDepth
			signer, _ := testSigner(t)

			child, err := f.chain.Add(t.Context(), deepSpec, signer, "agent-key")
			if got, want := errors.Is(err, ErrDepthEscalation), true; got != want {
				t.Errorf("Chain.Add error = %v, errors.Is(_, ErrDepthEscalation) = %v, want %v", err, got, want)
			}
			if got, want := child != nil, false; got != want {
				t.Errorf("Chain.Add returned child = %v, want nil on error", child)
			}
			if got, want := len(f.chain.Authorities()), 3; got != want {
				t.Errorf("len(Authorities()) after grandchild rejection = %d, want %d", got, want)
			}
			if got, want := f.chain.Leaf(), beforeLeaf; got != want {
				t.Errorf("Leaf() after grandchild rejection = %p, want %p", got, want)
			}
		})
	}
}

// TestChain_NilRoot verifies a nil root yields an empty chain whose Add fails with ErrNilAuthority.
func TestChain_NilRoot(t *testing.T) {
	t.Parallel()
	chain := NewChain(nil)
	if got, want := chain.Leaf(), (*authority.Authority)(nil); got != want {
		t.Errorf("NewChain(nil).Leaf() = %v, want nil", got)
	}
	signer, _ := testSigner(t)
	child, err := chain.Add(t.Context(), testOpsSpec(), signer, "root-key")
	if got, want := errors.Is(err, authority.ErrNilAuthority), true; got != want {
		t.Errorf("Chain.Add error = %v, errors.Is(_, authority.ErrNilAuthority) = %v, want %v", err, got, want)
	}
	if got, want := child != nil, false; got != want {
		t.Errorf("Chain.Add returned child = %v, want nil", child)
	}
	if got, want := len(chain.Authorities()), 0; got != want {
		t.Errorf("len(Authorities()) = %d, want %d", got, want)
	}
}
