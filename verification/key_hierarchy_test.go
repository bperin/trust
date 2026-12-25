package verification

import (
	"crypto"
	"testing"
	"time"

	"github.com/bperin/trust/attestation"
	"github.com/bperin/trust/authority"
	"github.com/bperin/trust/claim"
	"github.com/bperin/trust/delegation"
	"github.com/bperin/trust/identity/did"
	"github.com/bperin/trust/signature"
)

const (
	hierarchyRootDID  = "did:trust:org-root"
	hierarchyOpsDID   = "did:trust:operational"
	hierarchyAgentDID = "did:trust:agent"

	hierarchyRootKey  = "root-key"
	hierarchyOpsKey   = "ops-key"
	hierarchyAgentKey = "agent-key"

	hierarchyResource = "project:alpha"
)

// hierarchyDepth returns a pointer to n for a DelegationConstraints.MaxDepth.
func hierarchyDepth(n int) *int { return &n }

// hierarchyScope returns the project scope shared by the fixture authorities.
func hierarchyScope() authority.Scope {
	return authority.Scope{Resources: []string{hierarchyResource}}
}

// hierarchyOpsSpec returns the operational authority spec below the org root.
func hierarchyOpsSpec(validity authority.Validity) delegation.DelegationSpec {
	return delegation.DelegationSpec{
		Subject:               hierarchyOpsDID,
		Capabilities:          []authority.Capability{authority.CapabilityAttest, authority.CapabilityDelegate},
		Scope:                 hierarchyScope(),
		Validity:              validity,
		DelegationConstraints: authority.DelegationConstraints{MaxDepth: hierarchyDepth(1)},
	}
}

// hierarchyAgentSpec returns the agent authority spec below the operational authority.
func hierarchyAgentSpec(validity authority.Validity) delegation.DelegationSpec {
	return delegation.DelegationSpec{
		Subject:               hierarchyAgentDID,
		Capabilities:          []authority.Capability{authority.CapabilityAttest, authority.CapabilityDelegate},
		Scope:                 hierarchyScope(),
		Validity:              validity,
		DelegationConstraints: authority.DelegationConstraints{MaxDepth: hierarchyDepth(0)},
	}
}

// hierarchyFixture is a valid three-level authority hierarchy with a matching attestation.
type hierarchyFixture struct {
	now         time.Time
	validity    authority.Validity
	root        *authority.Authority
	chain       *delegation.Chain
	resolver    *stubResolver
	att         *attestation.Attestation
	rootSigner  signature.Signer
	opsSigner   signature.Signer
	agentSigner signature.Signer
	rootPub     crypto.PublicKey
	opsPub      crypto.PublicKey
	agentPub    crypto.PublicKey
}

// newHierarchyFixture builds org root -> operational -> agent authorities and an agent attestation.
func newHierarchyFixture(t *testing.T) *hierarchyFixture {
	t.Helper()
	return newHierarchyFixtureFor(t, signature.AlgorithmEdDSA)
}

// newHierarchyFixtureFor builds an authority hierarchy whose keys all use alg.
func newHierarchyFixtureFor(t *testing.T, alg signature.Algorithm) *hierarchyFixture {
	t.Helper()
	now := time.Now().Truncate(time.Second).UTC()
	validity := authority.Validity{NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour)}
	rootPriv, rootPub := newKeyPair(t, alg)
	opsPriv, opsPub := newKeyPair(t, alg)
	agentPriv, agentPub := newKeyPair(t, alg)
	rootSigner := mustSigner(t, rootPriv)
	opsSigner := mustSigner(t, opsPriv)
	agentSigner := mustSigner(t, agentPriv)

	root := &authority.Authority{
		Subject:               hierarchyRootDID,
		Capabilities:          []authority.Capability{authority.CapabilityAttest, authority.CapabilityDelegate},
		Scope:                 hierarchyScope(),
		Validity:              validity,
		DelegationConstraints: authority.DelegationConstraints{MaxDepth: hierarchyDepth(2)},
		Status:                authority.StatusActive,
	}
	if err := authority.SignAuthority(t.Context(), root, rootSigner, hierarchyRootKey); err != nil {
		t.Fatalf("SignAuthority(root): got %v, want nil", err)
	}
	chain := delegation.NewChain(root)
	if _, err := chain.Add(t.Context(), hierarchyOpsSpec(validity), rootSigner, hierarchyRootKey); err != nil {
		t.Fatalf("Chain.Add(operational): got %v, want nil", err)
	}
	leaf, err := chain.Add(t.Context(), hierarchyAgentSpec(validity), opsSigner, hierarchyOpsKey)
	if err != nil {
		t.Fatalf("Chain.Add(agent): got %v, want nil", err)
	}
	resolver := &stubResolver{docs: map[string]*did.Document{
		hierarchyRootDID: {
			ID:                 hierarchyRootDID,
			VerificationMethod: []did.Method{methodFor(t, hierarchyRootDID, hierarchyRootKey, rootPub)},
		},
		hierarchyOpsDID: {
			ID:                 hierarchyOpsDID,
			VerificationMethod: []did.Method{methodFor(t, hierarchyOpsDID, hierarchyOpsKey, opsPub)},
		},
		hierarchyAgentDID: {
			ID:                 hierarchyAgentDID,
			VerificationMethod: []did.Method{methodFor(t, hierarchyAgentDID, hierarchyAgentKey, agentPub)},
		},
	}}
	h := &hierarchyFixture{
		now:         now,
		validity:    validity,
		root:        root,
		chain:       chain,
		resolver:    resolver,
		rootSigner:  rootSigner,
		opsSigner:   opsSigner,
		agentSigner: agentSigner,
		rootPub:     rootPub,
		opsPub:      opsPub,
		agentPub:    agentPub,
	}
	h.att = h.newAttestation(t, leaf)
	return h
}

// newAttestation builds and signs an agent attestation authorizing under leaf.
func (h *hierarchyFixture) newAttestation(t *testing.T, leaf *authority.Authority) *attestation.Attestation {
	t.Helper()
	ref, err := authority.CanonicalHash(leaf)
	if err != nil {
		t.Fatalf("CanonicalHash(leaf): got %v, want nil", err)
	}
	nonce, err := attestation.NewNonce()
	if err != nil {
		t.Fatalf("attestation.NewNonce: got %v, want nil", err)
	}
	att := &attestation.Attestation{
		Issuer:            hierarchyAgentDID,
		SigningKeyID:      hierarchyAgentKey,
		SigningKeyVersion: 1,
		AuthorityRef:      hashRefHex(ref),
		Capability:        authority.CapabilityAttest,
		Claim: claim.Claim{
			Issuer:     hierarchyAgentDID,
			Subject:    "did:trust:subject",
			Type:       claim.ClaimType{Namespace: "trust", Name: "role"},
			Value:      map[string]any{"role": "admin"},
			Scope:      hierarchyScope(),
			Validity:   h.validity,
			Provenance: claim.Provenance{Source: "hierarchy-fixture", Method: "self-attested", Timestamp: h.now},
		},
		IssuedAt: h.now,
		Validity: h.validity,
		Status:   authority.StatusActive,
		Nonce:    nonce,
	}
	if err := attestation.SignAttestation(t.Context(), att, h.agentSigner, hierarchyAgentKey); err != nil {
		t.Fatalf("SignAttestation: got %v, want nil", err)
	}
	return att
}

// reissue points the fixture attestation at leaf and re-signs it.
func (h *hierarchyFixture) reissue(t *testing.T, leaf *authority.Authority) {
	t.Helper()
	ref, err := authority.CanonicalHash(leaf)
	if err != nil {
		t.Fatalf("CanonicalHash(leaf): got %v, want nil", err)
	}
	h.att.AuthorityRef = hashRefHex(ref)
	if err := attestation.SignAttestation(t.Context(), h.att, h.agentSigner, hierarchyAgentKey); err != nil {
		t.Fatalf("SignAttestation: got %v, want nil", err)
	}
}

// inputs assembles Engine.Verify inputs from the fixture's current chain and attestation.
func (h *hierarchyFixture) inputs() Inputs {
	return Inputs{
		Attestation:      h.att,
		SigningKey:       h.agentPub,
		Chain:            hierarchyHops(h.chain),
		IdentityResolver: h.resolver,
		KeyVersions:      []KeyVersion{{Version: 1, BoundAt: h.now.Add(-time.Hour)}},
		Now:              h.now,
	}
}

// hierarchyHops pairs each chain authority with its recorded proof key in leaf-to-root order.
func hierarchyHops(chain *delegation.Chain) []AuthorityHop {
	authorities := chain.Authorities()
	keys := chain.PublicKeys()
	hops := make([]AuthorityHop, len(authorities))
	for i := range authorities {
		hops[i] = AuthorityHop{Authority: authorities[i], PublicKey: keys[i]}
	}
	return hops
}

// TestKeyHierarchy_ThreeLevelChainVerifies verifies org root -> operational -> agent through Engine.Verify with identity required.
func TestKeyHierarchy_ThreeLevelChainVerifies(t *testing.T) {
	t.Parallel()
	h := newHierarchyFixture(t)
	hops := hierarchyHops(h.chain)
	wantSubjects := []string{hierarchyAgentDID, hierarchyOpsDID, hierarchyRootDID}
	if got, want := len(hops), len(wantSubjects); got != want {
		t.Fatalf("len(Chain) = %d, want %d", got, want)
	}
	for i, want := range wantSubjects {
		if got := hops[i].Authority.Subject; got != want {
			t.Errorf("Chain[%d].Authority.Subject = %q, want %q", i, got, want)
		}
		if err := authority.VerifyAuthorityProof(hops[i].Authority, hops[i].PublicKey); err != nil {
			t.Errorf("VerifyAuthorityProof(Chain[%d]) = %v, want nil", i, err)
		}
	}
	if got, want := samePublicKey(hops[0].PublicKey, h.opsPub), true; got != want {
		t.Errorf("Chain[0].PublicKey matches operational key = %v, want %v", got, want)
	}
	if got, want := samePublicKey(hops[1].PublicKey, h.rootPub), true; got != want {
		t.Errorf("Chain[1].PublicKey matches root key = %v, want %v", got, want)
	}
	if got, want := samePublicKey(hops[2].PublicKey, h.rootPub), true; got != want {
		t.Errorf("Chain[2].PublicKey matches root key = %v, want %v", got, want)
	}
	if got, want := h.chain.Leaf().Subject, hierarchyAgentDID; got != want {
		t.Errorf("Leaf().Subject = %q, want %q", got, want)
	}
	if got, want := hops[2].Authority.Parent == nil, true; got != want {
		t.Errorf("root.Parent nil = %v, want %v", got, want)
	}
	res, err := NewEngine(WithRequireIdentity()).Verify(h.inputs())
	attackAssertValid(t, res, err)
}

// testRotateOperationalKey re-signs the agent link with a new operational key and updates the resolver.
func testRotateOperationalKey(t *testing.T, h *hierarchyFixture) {
	t.Helper()
	newPriv, newPub := newKeyPair(t, signature.AlgorithmEdDSA)
	newSigner := mustSigner(t, newPriv)
	rotatedLeaf, err := h.chain.Rotate(t.Context(), newSigner, "ops-key-2")
	if err != nil {
		t.Fatalf("Chain.Rotate: got %v, want nil", err)
	}
	h.resolver.docs[hierarchyOpsDID] = &did.Document{
		ID:                 hierarchyOpsDID,
		VerificationMethod: []did.Method{methodFor(t, hierarchyOpsDID, "ops-key-2", newPub)},
	}
	h.reissue(t, rotatedLeaf)
}

// testRotateRootKey rotates the root key and rebuilds ops and agent under the rotated root.
func testRotateRootKey(t *testing.T, h *hierarchyFixture) {
	t.Helper()
	newPriv, newPub := newKeyPair(t, signature.AlgorithmEdDSA)
	newSigner := mustSigner(t, newPriv)
	oldHash, err := authority.CanonicalHash(h.root)
	if err != nil {
		t.Fatalf("CanonicalHash(root): got %v, want nil", err)
	}
	rotatedRoot, err := delegation.Rotate(t.Context(), h.root, newSigner, "root-key-2")
	if err != nil {
		t.Fatalf("delegation.Rotate(root): got %v, want nil", err)
	}
	newHash, err := authority.CanonicalHash(rotatedRoot)
	if err != nil {
		t.Fatalf("CanonicalHash(rotated root): got %v, want nil", err)
	}
	if got, want := newHash == oldHash, false; got != want {
		t.Errorf("rotated root hash equals old hash = %v, want %v", got, want)
	}
	chain := delegation.NewChain(rotatedRoot)
	if _, err := chain.Add(t.Context(), hierarchyOpsSpec(h.validity), newSigner, "root-key-2"); err != nil {
		t.Fatalf("Chain.Add(operational) under rotated root: got %v, want nil", err)
	}
	leaf, err := chain.Add(t.Context(), hierarchyAgentSpec(h.validity), h.opsSigner, hierarchyOpsKey)
	if err != nil {
		t.Fatalf("Chain.Add(agent) under rotated root: got %v, want nil", err)
	}
	h.resolver.docs[hierarchyRootDID] = &did.Document{
		ID:                 hierarchyRootDID,
		VerificationMethod: []did.Method{methodFor(t, hierarchyRootDID, "root-key-2", newPub)},
	}
	h.chain = chain
	h.reissue(t, leaf)
}

// TestKeyHierarchy_RotationVerifies verifies an operational-key rotation and a root-key rotation both produce a valid chain.
func TestKeyHierarchy_RotationVerifies(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name   string
		rotate func(t *testing.T, h *hierarchyFixture)
	}{
		{name: "operational key re-signs the agent link", rotate: testRotateOperationalKey},
		{name: "root key rotation rebuilds the chain", rotate: testRotateRootKey},
	}
	for _, tt := range tests {
		tt := tt
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			h := newHierarchyFixture(t)
			tt.rotate(t, h)
			res, err := NewEngine(WithRequireIdentity()).Verify(h.inputs())
			attackAssertValid(t, res, err)
		})
	}
}

// TestKeyHierarchy_RevokedHopFailsVerification verifies revoking any hop fails Engine.Verify with ErrRevoked at that hop.
func TestKeyHierarchy_RevokedHopFailsVerification(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name string
		hop  int
	}{
		{name: "revoked leaf hop", hop: 0},
		{name: "revoked operational parent hop", hop: 1},
		{name: "revoked root parent hop", hop: 2},
	}
	for _, tt := range tests {
		tt := tt
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			h := newHierarchyFixture(t)
			h.chain.Authorities()[tt.hop].Status = authority.StatusRevoked
			res, err := NewEngine(WithRequireIdentity()).Verify(h.inputs())
			if err != nil {
				t.Fatalf("Verify: got %v, want nil", err)
			}
			attackAssertFailure(t, res, CheckRevocation, ErrRevoked, tt.hop)
		})
	}
}

// TestKeyHierarchy_WrongSignerRejected verifies a child signed by a key other than the parent subject's key fails signer binding.
func TestKeyHierarchy_WrongSignerRejected(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name  string
		keyID string
	}{
		{name: "wrong key under the parent's key ID", keyID: hierarchyOpsKey},
		{name: "wrong key under an unbound key ID", keyID: "ops-key-rogue"},
	}
	for _, tt := range tests {
		tt := tt
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			h := newHierarchyFixture(t)
			wrongPriv, _ := newKeyPair(t, signature.AlgorithmEdDSA)
			wrongSigner := mustSigner(t, wrongPriv)
			badChain := delegation.NewChain(h.root)
			if _, err := badChain.Add(t.Context(), hierarchyOpsSpec(h.validity), h.rootSigner, hierarchyRootKey); err != nil {
				t.Fatalf("Chain.Add(operational): got %v, want nil", err)
			}
			badLeaf, err := badChain.Add(t.Context(), hierarchyAgentSpec(h.validity), wrongSigner, tt.keyID)
			if err != nil {
				t.Fatalf("Chain.Add(agent signed by wrong key): got %v, want nil (verification must reject it)", err)
			}
			h.reissue(t, badLeaf)
			in := h.inputs()
			in.Chain = hierarchyHops(badChain)
			res, err := NewEngine(WithRequireIdentity()).Verify(in)
			if err != nil {
				t.Fatalf("Verify: got %v, want nil", err)
			}
			attackAssertFailure(t, res, CheckChainLink, ErrKeyBinding, 0)
		})
	}
}

// assertMLDSAHierarchyProofs checks every hop proof uses alg and verifies.
func assertMLDSAHierarchyProofs(t *testing.T, h *hierarchyFixture, alg signature.Algorithm) {
	t.Helper()
	for i, hop := range hierarchyHops(h.chain) {
		if got, want := hop.Authority.Proof.Algorithm, alg; got != want {
			t.Errorf("hop %d proof algorithm = %s, want %s", i, got.JOSE(), want.JOSE())
		}
		if err := authority.VerifyAuthorityProof(hop.Authority, hop.PublicKey); err != nil {
			t.Errorf("VerifyAuthorityProof(hop %d): got %v, want nil", i, err)
		}
	}
}

// assertAKPResolverMethods checks each DID document binds one AKP JWK declaring alg.
func assertAKPResolverMethods(t *testing.T, resolver *stubResolver, alg signature.Algorithm) {
	t.Helper()
	for _, docID := range []string{hierarchyRootDID, hierarchyOpsDID, hierarchyAgentDID} {
		doc := resolver.docs[docID]
		if got, want := len(doc.VerificationMethod), 1; got != want {
			t.Fatalf("%s verification methods = %d, want %d", docID, got, want)
		}
		jwk := doc.VerificationMethod[0].PublicKeyJWK
		if got, want := jwk["kty"], "AKP"; got != want {
			t.Errorf("%s JWK kty = %v, want %v", docID, got, want)
		}
		if got, want := jwk["alg"], alg.JOSE(); got != want {
			t.Errorf("%s JWK alg = %v, want %v", docID, got, want)
		}
	}
}

// TestKeyHierarchy_MLDSAChainVerifies verifies every ML-DSA parameter set end to end with identity required.
func TestKeyHierarchy_MLDSAChainVerifies(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name string
		alg  signature.Algorithm
	}{
		{name: "ML-DSA-44", alg: signature.AlgorithmMLDSA44},
		{name: "ML-DSA-65", alg: signature.AlgorithmMLDSA65},
		{name: "ML-DSA-87", alg: signature.AlgorithmMLDSA87},
	}
	for _, tt := range tests {
		tt := tt
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			h := newHierarchyFixtureFor(t, tt.alg)
			if got, want := h.att.Algorithm, tt.alg; got != want {
				t.Fatalf("attestation algorithm = %s, want %s", got.JOSE(), want.JOSE())
			}
			assertMLDSAHierarchyProofs(t, h, tt.alg)
			assertAKPResolverMethods(t, h.resolver, tt.alg)
			res, err := NewEngine(WithRequireIdentity()).Verify(h.inputs())
			attackAssertValid(t, res, err)
			if got, want := checkStatus(res, CheckKeyBinding), CheckPassed; got != want {
				t.Errorf("CheckKeyBinding status = %v, want %v", got, want)
			}
			if got, want := checkStatus(res, CheckChainLink), CheckPassed; got != want {
				t.Errorf("CheckChainLink status = %v, want %v", got, want)
			}
		})
	}
}
