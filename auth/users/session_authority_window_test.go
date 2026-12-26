package users

import (
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/bperin/trust/authority"
	"github.com/bperin/trust/delegation"
)

func TestVerifyAuthorityTemporalBounds(t *testing.T) {
	fx := openAuthFixture(t)
	chain := mustLoginChain(t, fx.auth, fx.viewer.Email)
	now := time.Now()
	if err := fx.auth.VerifyAuthority(t.Context(), chain, fx.viewer.ID, now); err != nil {
		t.Fatalf("baseline VerifyAuthority = %v, want nil", err)
	}
	cases := []struct {
		name string
		at   time.Time
	}{
		{"after leaf expiry", chain.Leaf.Validity.NotAfter.Add(time.Second)},
		{"after root expiry", chain.Root.Validity.NotAfter.Add(time.Second)},
		{"before leaf not-before", chain.Leaf.Validity.NotBefore.Add(-time.Second)},
		{"before root not-before", chain.Root.Validity.NotBefore.Add(-time.Second)},
		{"expired token window reused", now.Add(fx.auth.ttl + time.Minute)},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			err := fx.auth.VerifyAuthority(t.Context(), chain, fx.viewer.ID, tc.at)
			if !errors.Is(err, ErrAuthorityInvalid) {
				t.Fatalf("VerifyAuthority at %v error = %v, want ErrAuthorityInvalid", tc.at, err)
			}
		})
	}
}

func deriveAuthorityLeaf(t *testing.T, auth *Auth, root *authority.Authority, subject string, caps []authority.Capability, notAfter time.Time) *authority.Authority {
	t.Helper()
	leaf, err := delegation.DeriveSigned(t.Context(), root, delegation.DelegationSpec{
		Subject:      subject,
		Capabilities: caps,
		Validity: authority.Validity{
			NotBefore: time.Now().UTC().Add(-time.Second),
			NotAfter:  notAfter,
		},
		DelegationConstraints: authority.DelegationConstraints{MaxDepth: intPtr(0)},
	}, auth.authoritySigner, authorityRootKeyID)
	if err != nil {
		t.Fatalf("DeriveSigned: %v", err)
	}
	return leaf
}

func TestVerifyAuthorityRejectsLeafBeyondTTL(t *testing.T) {
	fx := openAuthFixture(t)
	base := mustLoginChain(t, fx.auth, fx.viewer.Email)
	now := time.Now().UTC()

	overLong := deriveAuthorityLeaf(t, fx.auth, base.Root, fx.viewer.ID, base.Leaf.Capabilities,
		now.Add(fx.auth.ttl+time.Minute))
	err := fx.auth.VerifyAuthority(t.Context(), AuthorityChain{Root: base.Root, Leaf: overLong}, fx.viewer.ID, now)
	if !errors.Is(err, ErrAuthorityInvalid) {
		t.Fatalf("VerifyAuthority(leaf beyond TTL) error = %v, want ErrAuthorityInvalid", err)
	}
	if !strings.Contains(err.Error(), "TTL") {
		t.Errorf("VerifyAuthority(leaf beyond TTL) error = %v, want a TTL policy rejection", err)
	}

	within := deriveAuthorityLeaf(t, fx.auth, base.Root, fx.viewer.ID, base.Leaf.Capabilities,
		now.Add(fx.auth.ttl-time.Minute))
	if err := fx.auth.VerifyAuthority(t.Context(), AuthorityChain{Root: base.Root, Leaf: within}, fx.viewer.ID, now); err != nil {
		t.Errorf("VerifyAuthority(leaf within TTL) = %v, want nil", err)
	}
}

func TestVerifyAuthorityRejectsDisabledSubject(t *testing.T) {
	fx := openAuthFixture(t)
	chain := mustLoginChain(t, fx.auth, fx.viewer.Email)
	if _, err := fx.env.store.UpdateUserStatus(t.Context(), fx.viewer.ID, StatusDisabled, "test"); err != nil {
		t.Fatalf("disable viewer: %v", err)
	}
	if err := fx.auth.VerifyAuthority(t.Context(), chain, fx.viewer.ID, time.Now()); !errors.Is(err, ErrAuthorityInvalid) {
		t.Errorf("VerifyAuthority(disabled subject) error = %v, want ErrAuthorityInvalid", err)
	}
}
