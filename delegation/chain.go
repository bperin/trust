package delegation

import (
	"context"
	"crypto"
	"fmt"
	"slices"

	"github.com/bperin/trust/authority"
	"github.com/bperin/trust/signature"
)

// DeriveSigned derives a child of parent per spec and signs it with signer under keyID.
func DeriveSigned(ctx context.Context, parent *authority.Authority, spec DelegationSpec, signer signature.Signer, keyID string) (*authority.Authority, error) {
	if parent == nil {
		return nil, fmt.Errorf("delegation: derive signed: %w", authority.ErrNilAuthority)
	}
	if !slices.Contains(parent.Capabilities, authority.CapabilityDelegate) {
		return nil, fmt.Errorf("delegation: derive signed: %w", ErrNoDelegationAuthority)
	}
	child, err := Derive(parent, spec)
	if err != nil {
		return nil, err
	}
	if err := authority.SignAuthority(ctx, child, signer, keyID); err != nil {
		return nil, fmt.Errorf("delegation: derive signed: %w", err)
	}
	return child, nil
}

// Chain builds an authority hierarchy root to leaf and exposes it leaf to root for verification.
type Chain struct {
	hops []chainHop
}

// chainHop pairs an authority with the public key that verifies its proof.
type chainHop struct {
	authority *authority.Authority
	publicKey crypto.PublicKey
}

// NewChain starts a chain at root; a nil root yields an empty chain.
func NewChain(root *authority.Authority) *Chain {
	if root == nil {
		return &Chain{}
	}
	return &Chain{hops: []chainHop{{authority: root}}}
}

// Add derives and signs the next authority from the current leaf, then appends it; the first Add also records the root's key.
func (c *Chain) Add(ctx context.Context, spec DelegationSpec, signer signature.Signer, keyID string) (*authority.Authority, error) {
	if c == nil || len(c.hops) == 0 || c.hops[len(c.hops)-1].authority == nil {
		return nil, fmt.Errorf("delegation: chain add: %w", authority.ErrNilAuthority)
	}
	parent := c.hops[len(c.hops)-1].authority
	child, err := DeriveSigned(ctx, parent, spec, signer, keyID)
	if err != nil {
		return nil, err
	}
	pub, err := signer.PublicKey(ctx)
	if err != nil {
		return nil, fmt.Errorf("delegation: chain add: signer public key: %w", err)
	}
	if c.hops[0].publicKey == nil {
		c.hops[0].publicKey = pub
	}
	c.hops = append(c.hops, chainHop{authority: child, publicKey: pub})
	return child, nil
}

// Leaf returns the current leaf authority, or nil for a chain without one.
func (c *Chain) Leaf() *authority.Authority {
	if c == nil || len(c.hops) == 0 {
		return nil
	}
	return c.hops[len(c.hops)-1].authority
}

// Authorities returns the chain leaf to root, the order verification.Inputs.Chain expects.
func (c *Chain) Authorities() []*authority.Authority {
	if c == nil || len(c.hops) == 0 {
		return nil
	}
	out := make([]*authority.Authority, len(c.hops))
	for i := range c.hops {
		out[len(c.hops)-1-i] = c.hops[i].authority
	}
	return out
}

// PublicKeys returns each hop's proof-verifying key aligned leaf to root with Authorities; the root's key is recorded by the first Add or a root-only Rotate.
func (c *Chain) PublicKeys() []crypto.PublicKey {
	if c == nil || len(c.hops) == 0 {
		return nil
	}
	out := make([]crypto.PublicKey, len(c.hops))
	for i := range c.hops {
		out[len(c.hops)-1-i] = c.hops[i].publicKey
	}
	return out
}

// Rotate returns a copy of auth re-signed by signer under keyID, leaving auth unchanged.
func Rotate(ctx context.Context, auth *authority.Authority, signer signature.Signer, keyID string) (*authority.Authority, error) {
	if auth == nil {
		return nil, fmt.Errorf("delegation: rotate: %w", authority.ErrNilAuthority)
	}
	rotated := *auth
	if err := authority.SignAuthority(ctx, &rotated, signer, keyID); err != nil {
		return nil, fmt.Errorf("delegation: rotate: %w", err)
	}
	return &rotated, nil
}

// Rotate re-signs the chain's leaf with signer under keyID, keeping the parent links and parent-hop keys unchanged.
func (c *Chain) Rotate(ctx context.Context, signer signature.Signer, keyID string) (*authority.Authority, error) {
	if c == nil || len(c.hops) == 0 || c.hops[len(c.hops)-1].authority == nil {
		return nil, fmt.Errorf("delegation: chain rotate: %w", authority.ErrNilAuthority)
	}
	leaf := &c.hops[len(c.hops)-1]
	rotated, err := Rotate(ctx, leaf.authority, signer, keyID)
	if err != nil {
		return nil, err
	}
	pub, err := signer.PublicKey(ctx)
	if err != nil {
		return nil, fmt.Errorf("delegation: chain rotate: signer public key: %w", err)
	}
	leaf.authority = rotated
	leaf.publicKey = pub
	return rotated, nil
}
