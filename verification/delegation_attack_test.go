package verification

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/bperin/trust/authority"
	"github.com/bperin/trust/identity/did"
	"github.com/bperin/trust/signature"
)

// TestChainLinkSelfDelegationRejected proves a subject cannot self-sign a delegated subset of another subject's authority.
func TestChainLinkSelfDelegationRejected(t *testing.T) {
	t.Parallel()

	now := time.Now().Truncate(time.Second).UTC()
	validity := authority.Validity{NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour)}
	alicePriv, alicePub := newKeyPair(t, signature.AlgorithmEdDSA)
	malloryPriv, malloryPub := newKeyPair(t, signature.AlgorithmEdDSA)
	ctx := context.Background()

	root := &authority.Authority{
		Subject:      "did:trust:alice",
		Capabilities: []authority.Capability{authority.CapabilityAttest, authority.CapabilityDelegate},
		Validity:     validity,
		Status:       authority.StatusActive,
	}
	if err := authority.SignAuthority(ctx, root, mustSigner(t, alicePriv), "alice-key"); err != nil {
		t.Fatalf("sign root: %v", err)
	}

	// Mallory self-signs a subset child of Alice's authority — Alice never delegated.
	child := &authority.Authority{
		Subject:      "did:trust:mallory",
		Capabilities: []authority.Capability{authority.CapabilityAttest},
		Validity:     validity,
		Status:       authority.StatusActive,
	}
	if err := setParentFromHash(child, root); err != nil {
		t.Fatalf("link child: %v", err)
	}
	if err := authority.SignAuthority(ctx, child, mustSigner(t, malloryPriv), "mallory-key"); err != nil {
		t.Fatalf("sign child: %v", err)
	}

	resolver := &stubResolver{docs: map[string]*did.Document{
		"did:trust:alice":   {ID: "did:trust:alice", VerificationMethod: []did.Method{methodFor(t, "did:trust:alice", "alice-key", alicePub)}},
		"did:trust:mallory": {ID: "did:trust:mallory", VerificationMethod: []did.Method{methodFor(t, "did:trust:mallory", "mallory-key", malloryPub)}},
	}}
	check := &checkContext{
		in: Inputs{
			Chain: []AuthorityHop{
				{Authority: child, PublicKey: malloryPub},
				{Authority: root, PublicKey: alicePub},
			},
			IdentityResolver: resolver,
		},
		e:   NewEngine(),
		hop: -1,
	}

	err := checkChainLink(check)
	if err == nil {
		t.Fatal("self-delegation accepted; want rejection")
	}
	if !errors.Is(err, ErrKeyBinding) {
		t.Fatalf("got %v, want ErrKeyBinding", err)
	}
}

// TestChainLinkRequiresDelegateCapability proves a parent without the delegate capability cannot grant a child.
func TestChainLinkRequiresDelegateCapability(t *testing.T) {
	t.Parallel()

	now := time.Now().Truncate(time.Second).UTC()
	validity := authority.Validity{NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour)}
	alicePriv, alicePub := newKeyPair(t, signature.AlgorithmEdDSA)
	ctx := context.Background()

	root := &authority.Authority{
		Subject:      "did:trust:alice",
		Capabilities: []authority.Capability{authority.CapabilityAttest},
		Validity:     validity,
		Status:       authority.StatusActive,
	}
	if err := authority.SignAuthority(ctx, root, mustSigner(t, alicePriv), "alice-key"); err != nil {
		t.Fatalf("sign root: %v", err)
	}

	child := &authority.Authority{
		Subject:      "did:trust:bob",
		Capabilities: []authority.Capability{authority.CapabilityAttest},
		Validity:     validity,
		Status:       authority.StatusActive,
	}
	if err := setParentFromHash(child, root); err != nil {
		t.Fatalf("link child: %v", err)
	}
	if err := authority.SignAuthority(ctx, child, mustSigner(t, alicePriv), "alice-key"); err != nil {
		t.Fatalf("sign child: %v", err)
	}

	resolver := &stubResolver{docs: map[string]*did.Document{
		"did:trust:alice": {ID: "did:trust:alice", VerificationMethod: []did.Method{methodFor(t, "did:trust:alice", "alice-key", alicePub)}},
	}}
	check := &checkContext{
		in: Inputs{
			Chain: []AuthorityHop{
				{Authority: child, PublicKey: alicePub},
				{Authority: root, PublicKey: alicePub},
			},
			IdentityResolver: resolver,
		},
		e:   NewEngine(),
		hop: -1,
	}

	err := checkChainLink(check)
	if err == nil {
		t.Fatal("delegation without delegate capability accepted; want rejection")
	}
	if !errors.Is(err, ErrCapabilityNotGranted) {
		t.Fatalf("got %v, want ErrCapabilityNotGranted", err)
	}
}
