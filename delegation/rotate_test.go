package delegation

import (
	"bytes"
	"encoding/hex"
	"errors"
	"fmt"
	"testing"

	"github.com/bperin/trust/authority"
)

// TestRotate_ReSignsCopy verifies Rotate returns a copy re-signed under the new key without mutating the original.
func TestRotate_ReSignsCopy(t *testing.T) {
	t.Parallel()
	f := newChainFixture(t)
	ops := f.chain.Authorities()[1]
	oldHash, err := authority.CanonicalHash(ops)
	if err != nil {
		t.Fatalf("CanonicalHash(ops): got %v, want nil", err)
	}
	oldKeyID := ops.Proof.KeyID
	oldSig := bytes.Clone(ops.Proof.Signature)
	if ops.Parent == nil {
		t.Fatal("operational authority Parent = nil, want root hash")
	}
	oldParent := *ops.Parent
	newSigner, newPub := testSigner(t)

	rotated, err := Rotate(t.Context(), ops, newSigner, "root-key-2")
	if err != nil {
		t.Fatalf("Rotate: got %v, want nil", err)
	}
	newHash, err := authority.CanonicalHash(rotated)
	if err != nil {
		t.Fatalf("CanonicalHash(rotated): got %v, want nil", err)
	}
	rotatedProofErr := authority.VerifyAuthorityProof(rotated, newPub)
	rotatedOldKeyErr := authority.VerifyAuthorityProof(rotated, f.rootPub)
	originalProofErr := authority.VerifyAuthorityProof(ops, f.rootPub)
	subsetErr := VerifySubset(rotated, f.root)
	sigUnchanged := bytes.Equal(ops.Proof.Signature, oldSig)

	assertChecks(t, []check{
		{name: "Rotate returned a copy", ok: rotated != ops, got: rotated == ops, want: false},
		{name: "rotated.Proof.KeyID", ok: rotated.Proof.KeyID == "root-key-2", got: rotated.Proof.KeyID, want: "root-key-2"},
		{name: "rotated.Subject", ok: rotated.Subject == ops.Subject, got: rotated.Subject, want: ops.Subject},
		{name: "rotated.Parent", ok: derefRef(rotated.Parent) == oldParent, got: derefRef(rotated.Parent), want: oldParent},
		{name: "VerifyAuthorityProof(rotated, newPub)", ok: rotatedProofErr == nil, got: rotatedProofErr, want: nil},
		{name: "VerifyAuthorityProof(rotated, old root key)", ok: rotatedOldKeyErr != nil, got: rotatedOldKeyErr, want: "non-nil"},
		{name: "original.Proof.KeyID", ok: ops.Proof.KeyID == oldKeyID, got: ops.Proof.KeyID, want: oldKeyID},
		{name: "original.Proof.Signature unchanged", ok: sigUnchanged, got: sigUnchanged, want: true},
		{name: "VerifyAuthorityProof(original, f.rootPub)", ok: originalProofErr == nil, got: originalProofErr, want: nil},
		{name: "rotated hash differs", ok: newHash != oldHash, got: hex.EncodeToString(newHash[:]), want: "different from " + hex.EncodeToString(oldHash[:])},
		{name: "VerifySubset(rotated, root)", ok: subsetErr == nil, got: subsetErr, want: nil},
	})
}

// TestRotate_NilAuthority verifies Rotate rejects a nil authority.
func TestRotate_NilAuthority(t *testing.T) {
	t.Parallel()
	signer, _ := testSigner(t)
	rotated, err := Rotate(t.Context(), nil, signer, "root-key-2")
	if got, want := errors.Is(err, authority.ErrNilAuthority), true; got != want {
		t.Errorf("Rotate error = %v, errors.Is(_, authority.ErrNilAuthority) = %v, want %v", err, got, want)
	}
	if got, want := rotated != nil, false; got != want {
		t.Errorf("Rotate returned authority = %v, want nil", rotated)
	}
}

// TestChain_RotateLeafKeepsParents verifies rotating the leaf re-signs it under the new operational key while parent hops, parent links, and parent-hop keys stay unchanged.
func TestChain_RotateLeafKeepsParents(t *testing.T) {
	t.Parallel()
	f := newChainFixture(t)
	before := f.chain.Authorities()
	oldLeaf := f.chain.Leaf()
	oldParentRef := derefRef(oldLeaf.Parent)
	ph, err := authority.CanonicalHash(before[1])
	if err != nil {
		t.Fatalf("CanonicalHash(operational): got %v, want nil", err)
	}
	newSigner, newPub := testSigner(t)

	rotated, err := f.chain.Rotate(t.Context(), newSigner, "ops-key-2")
	if err != nil {
		t.Fatalf("Chain.Rotate: got %v, want nil", err)
	}
	after := f.chain.Authorities()
	if got, want := len(after), 3; got != want {
		t.Fatalf("len(Authorities()) after rotate = %d, want %d", got, want)
	}
	keys := f.chain.PublicKeys()
	if got, want := len(keys), len(after); got != want {
		t.Fatalf("len(PublicKeys()) after rotate = %d, want %d", got, want)
	}
	oldProofErr := authority.VerifyAuthorityProof(oldLeaf, f.opsPub)
	newProofErr := authority.VerifyAuthorityProof(rotated, newPub)

	checks := []check{
		{name: "Leaf()", ok: f.chain.Leaf() == rotated, got: f.chain.Leaf(), want: rotated},
		{name: "rotated is a copy", ok: rotated != oldLeaf, got: rotated == oldLeaf, want: false},
		{name: "oldLeaf.Proof.KeyID", ok: oldLeaf.Proof.KeyID == "ops-key", got: oldLeaf.Proof.KeyID, want: "ops-key"},
		{name: "VerifyAuthorityProof(old leaf, old ops key)", ok: oldProofErr == nil, got: oldProofErr, want: nil},
		{name: "VerifyAuthorityProof(rotated leaf, new ops key)", ok: newProofErr == nil, got: newProofErr, want: nil},
		{name: "rotated.Parent", ok: derefRef(rotated.Parent) == oldParentRef, got: derefRef(rotated.Parent), want: oldParentRef},
		{name: "operational hop unchanged", ok: after[1] == before[1], got: after[1], want: before[1]},
		{name: "root hop unchanged", ok: after[2] == before[2], got: after[2], want: before[2]},
		{name: "PublicKeys()[0] matches new ops key", ok: sameTestPublicKey(t, keys[0], newPub), got: keys[0], want: newPub},
		{name: "PublicKeys()[1] matches root key", ok: sameTestPublicKey(t, keys[1], f.rootPub), got: keys[1], want: f.rootPub},
		{name: "PublicKeys()[2] matches root key", ok: sameTestPublicKey(t, keys[2], f.rootPub), got: keys[2], want: f.rootPub},
		{name: "old leaf Parent", ok: oldParentRef == hex.EncodeToString(ph[:]), got: oldParentRef, want: hex.EncodeToString(ph[:])},
	}
	for i, a := range after {
		checks = append(checks, check{name: fmt.Sprintf("VerifyAuthorityProof(hop %d)", i), ok: authority.VerifyAuthorityProof(a, keys[i]) == nil, got: authority.VerifyAuthorityProof(a, keys[i]), want: nil})
	}
	assertChecks(t, checks)
}

// TestChain_RotateRootThenAdd verifies rotating a root-only chain records the new root key and lets children be added under it.
func TestChain_RotateRootThenAdd(t *testing.T) {
	t.Parallel()
	root := testChainRoot()
	rootSigner, _ := testSigner(t)
	if err := authority.SignAuthority(t.Context(), root, rootSigner, "root-key"); err != nil {
		t.Fatalf("SignAuthority(root): got %v, want nil", err)
	}
	chain := NewChain(root)
	newSigner, newPub := testSigner(t)
	rotated, err := chain.Rotate(t.Context(), newSigner, "root-key-2")
	if err != nil {
		t.Fatalf("Chain.Rotate(root): got %v, want nil", err)
	}
	if _, err := chain.Add(t.Context(), testOpsSpec(), newSigner, "root-key-2"); err != nil {
		t.Fatalf("Chain.Add(operational): got %v, want nil", err)
	}
	auths := chain.Authorities()
	keys := chain.PublicKeys()
	if got, want := len(auths), 2; got != want {
		t.Fatalf("len(Authorities()) = %d, want %d", got, want)
	}
	if got, want := len(keys), 2; got != want {
		t.Fatalf("len(PublicKeys()) = %d, want %d", got, want)
	}
	rootHash, err := authority.CanonicalHash(rotated)
	if err != nil {
		t.Fatalf("CanonicalHash(rotated root): got %v, want nil", err)
	}
	rootProofErr := authority.VerifyAuthorityProof(auths[1], keys[1])
	childProofErr := authority.VerifyAuthorityProof(auths[0], keys[0])
	assertChecks(t, []check{
		{name: "Leaf()", ok: chain.Leaf() == auths[0], got: chain.Leaf(), want: auths[0]},
		{name: "rotated root hop", ok: auths[1] == rotated, got: auths[1], want: rotated},
		{name: "VerifyAuthorityProof(root)", ok: rootProofErr == nil, got: rootProofErr, want: nil},
		{name: "VerifyAuthorityProof(child)", ok: childProofErr == nil, got: childProofErr, want: nil},
		{name: "PublicKeys()[1] matches new root key", ok: sameTestPublicKey(t, keys[1], newPub), got: keys[1], want: newPub},
		{name: "PublicKeys()[0] matches new root key", ok: sameTestPublicKey(t, keys[0], newPub), got: keys[0], want: newPub},
		{name: "child.Parent", ok: derefRef(auths[0].Parent) == hex.EncodeToString(rootHash[:]), got: derefRef(auths[0].Parent), want: hex.EncodeToString(rootHash[:])},
	})
}
