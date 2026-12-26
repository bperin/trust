package users

import (
	"cmp"
	"context"
	"crypto"
	stded25519 "crypto/ed25519"
	"encoding/hex"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/bperin/trust/auth/httpauth"
	"github.com/bperin/trust/authority"
	trusted25519 "github.com/bperin/trust/crypto/ed25519"
	"github.com/bperin/trust/crypto/hkdf"
	"github.com/bperin/trust/delegation"
	"github.com/bperin/trust/signature"
)

// ErrAuthorityInvalid reports a chain that failed structural, proof, parent,
// subject, temporal, or live-capability verification. Every VerifyAuthority
// rejection wraps it.
var ErrAuthorityInvalid = errors.New("users: invalid authority chain")

// AuthorityChain is a signed org-root → user authority pair. Root is the
// self-asserted org-root authority; Leaf is the subject's delegated authority
// whose Parent is the root's canonical hash.
type AuthorityChain struct {
	Root *authority.Authority `json:"root"`
	Leaf *authority.Authority `json:"leaf"`
}

// authState is an immutable snapshot of the live role tree paired with the org
// root derived from it. Swapping the pair atomically keeps minting consistent:
// a leaf is always derived under the root that covers its role capabilities.
type authState struct {
	roles *httpauth.RoleSet
	root  *authority.Authority
}

// newAuthorityRootSigner builds the org-root Ed25519 signer. AuthoritySecret,
// when set, is the root key material; otherwise cfg.Secret is expanded under a
// distinct HKDF info string; with neither, a fresh ephemeral key is generated.
func newAuthorityRootSigner(cfg AuthConfig) (*signature.LocalSigner, error) {
	secret := cfg.AuthoritySecret
	if len(secret) == 0 {
		secret = cfg.Secret
	}
	priv, err := authorityRootPrivateKey(secret)
	if err != nil {
		return nil, err
	}
	signer, err := signature.NewLocalSigner(priv)
	if err != nil {
		return nil, fmt.Errorf("users: create authority root signer: %w", err)
	}
	return signer, nil
}

// authorityRootPrivateKey derives the root private key from secret, or generates
// an ephemeral one when secret is empty.
func authorityRootPrivateKey(secret []byte) (*trusted25519.PrivateKey, error) {
	if len(secret) == 0 {
		priv, _, err := trusted25519.GenerateKey()
		if err != nil {
			return nil, fmt.Errorf("users: generate authority root key: %w", err)
		}
		return priv, nil
	}
	seed, err := hkdf.DeriveKey(secret, nil, []byte(authorityRootHKDFInfo), stded25519.SeedSize)
	if err != nil {
		return nil, fmt.Errorf("users: derive authority root key: %w", err)
	}
	priv, err := trusted25519.NewPrivateKey(stded25519.NewKeyFromSeed(seed))
	if err != nil {
		return nil, fmt.Errorf("users: wrap authority root key: %w", err)
	}
	return priv, nil
}

// AuthorityRootPublicKey returns the Ed25519 public key that verifies the org
// root's proof and every user authority the root delegates.
func (a *Auth) AuthorityRootPublicKey() crypto.PublicKey {
	if a == nil {
		return nil
	}
	return a.authorityPub
}

// buildAuthorityRoot signs the org-root authority covering the union of every
// role's capabilities plus CapabilityDelegate, so any user role fits under it.
func (a *Auth) buildAuthorityRoot(ctx context.Context, roles []Role, set *httpauth.RoleSet, now time.Time) (*authority.Authority, error) {
	lifetime := authorityRootLifetime
	if a.ttl > lifetime {
		lifetime = a.ttl
	}
	root := &authority.Authority{
		Subject:      authorityRootSubject,
		Capabilities: rootCapabilities(roles, set),
		Validity: authority.Validity{
			NotBefore: now.Add(-authorityRootBackdate),
			NotAfter:  now.Add(lifetime),
		},
		DelegationConstraints: authority.DelegationConstraints{MaxDepth: intPtr(authorityRootMaxDepth)},
		Status:                authority.StatusActive,
	}
	if err := authority.SignAuthority(ctx, root, a.authoritySigner, authorityRootKeyID); err != nil {
		return nil, fmt.Errorf("users: sign authority root: %w", err)
	}
	return root, nil
}

// rootCapabilities unions the capabilities granted to every role and adds
// CapabilityDelegate so the root may derive user authorities.
func rootCapabilities(roles []Role, set *httpauth.RoleSet) []authority.Capability {
	granted := make(map[authority.Capability]struct{}, len(roles))
	for _, role := range roles {
		for _, capability := range roleAuthorityCapabilities(set.Capabilities(role.Name)) {
			granted[capability] = struct{}{}
		}
	}
	granted[authority.CapabilityDelegate] = struct{}{}
	return sortedAuthorityCapabilities(granted)
}

// roleAuthorityCapabilities converts role capability strings ("ns:name",
// "ns:*", or bare "*") into canonical, sorted authority capabilities.
// Strings that cannot be expressed as a capability (no namespace, name pair)
// are omitted; RoleSet enforcement still governs them.
//
// This intentionally does not use httpauth.CompileAuthority: that compiler
// requires a non-empty binding scope and expands wildcards against a catalog
// (the global universe), whereas a session leaf must mirror exactly the
// caller's own role capabilities. Wildcards therefore travel in their role
// form and VerifyAuthority checks them with RoleSet semantics.
func roleAuthorityCapabilities(capabilities []string) []authority.Capability {
	set := make(map[authority.Capability]struct{}, len(capabilities))
	for _, raw := range capabilities {
		if capability, ok := roleCapability(raw); ok {
			set[capability] = struct{}{}
		}
	}
	return sortedAuthorityCapabilities(set)
}

// roleCapability converts one role capability string. A bare "*" maps to the
// wildcard {*, *}; the authority model itself is not wildcard-aware, so
// verification compares this role form with RoleSet wildcard semantics.
func roleCapability(raw string) (authority.Capability, bool) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return authority.Capability{}, false
	}
	if trimmed == "*" {
		return authority.Capability{Namespace: "*", Name: "*"}, true
	}
	namespace, name, ok := strings.Cut(trimmed, ":")
	if !ok || namespace == "" || name == "" {
		return authority.Capability{}, false
	}
	return authority.Capability{Namespace: namespace, Name: name}, true
}

// roleCapabilityString renders a capability as its role string form.
func roleCapabilityString(capability authority.Capability) string {
	if capability.Namespace == "*" && capability.Name == "*" {
		return "*"
	}
	return capability.Namespace + ":" + capability.Name
}

func sortedAuthorityCapabilities(set map[authority.Capability]struct{}) []authority.Capability {
	out := make([]authority.Capability, 0, len(set))
	for capability := range set {
		out = append(out, capability)
	}
	slices.SortFunc(out, compareAuthorityCapabilities)
	return out
}

func compareAuthorityCapabilities(a, b authority.Capability) int {
	if c := cmp.Compare(a.Namespace, b.Namespace); c != 0 {
		return c
	}
	return cmp.Compare(a.Name, b.Name)
}

func intPtr(value int) *int { return &value }

// issueAuthorityChain derives and signs the user's leaf authority under the
// current org root. The leaf is valid from now until notAfter and cannot
// delegate further.
func (a *Auth) issueAuthorityChain(ctx context.Context, user User, notAfter time.Time) (*AuthorityChain, error) {
	state := a.state.Load()
	if state == nil || state.root == nil || a.authoritySigner == nil {
		return nil, fmt.Errorf("%w: authority root is not initialized", ErrAuthorityInvalid)
	}
	now := time.Now().UTC()
	if !notAfter.After(now) {
		return nil, fmt.Errorf("%w: authority validity window is empty", ErrAuthorityInvalid)
	}
	leaf, err := delegation.DeriveSigned(ctx, state.root, delegation.DelegationSpec{
		Subject:      user.ID,
		Capabilities: roleAuthorityCapabilities(state.roles.Capabilities(user.Role)),
		Validity:     authority.Validity{NotBefore: now, NotAfter: notAfter},
		DelegationConstraints: authority.DelegationConstraints{
			MaxDepth: intPtr(0),
		},
	}, a.authoritySigner, authorityRootKeyID)
	if err != nil {
		return nil, fmt.Errorf("users: derive user authority: %w", err)
	}
	return &AuthorityChain{Root: state.root, Leaf: leaf}, nil
}

// VerifyAuthority checks that chain is a current org-root → subject authority
// delegation:
//
//   - root and leaf are structurally valid, active, and the root is the
//     self-asserted org root holding CapabilityDelegate;
//   - both proofs verify under the org-root public key;
//   - leaf.Parent is the root's canonical hash, leaf.Subject is subject, and
//     delegation.VerifySubset holds;
//   - the root and leaf validity windows cover now, and the leaf does not
//     outlive the current token TTL policy;
//   - the subject is an active user and the leaf's capabilities are all
//     granted by that user's current live role.
//
// Any rejection wraps ErrAuthorityInvalid. The JWT and RoleSet enforcement
// paths are unchanged; callers opt in to authority verification.
func (a *Auth) VerifyAuthority(ctx context.Context, chain AuthorityChain, subject string, now time.Time) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if a == nil {
		return fmt.Errorf("%w: auth is nil", ErrAuthorityInvalid)
	}
	if err := verifyAuthorityStructure(chain); err != nil {
		return fmt.Errorf("%w: %w", ErrAuthorityInvalid, err)
	}
	if err := a.verifyAuthorityProofs(chain); err != nil {
		return fmt.Errorf("%w: %w", ErrAuthorityInvalid, err)
	}
	if err := verifyAuthorityLink(chain, subject); err != nil {
		return fmt.Errorf("%w: %w", ErrAuthorityInvalid, err)
	}
	if err := verifyAuthorityWindow(chain, now); err != nil {
		return fmt.Errorf("%w: %w", ErrAuthorityInvalid, err)
	}
	if err := a.verifyAuthorityLiveCapabilities(ctx, chain, subject, now); err != nil {
		return fmt.Errorf("%w: %w", ErrAuthorityInvalid, err)
	}
	return nil
}

// verifyAuthorityStructure applies authority.Validate plus the fixed org-root
// and active-status invariants for both hops.
func verifyAuthorityStructure(chain AuthorityChain) error {
	if err := authority.Validate(chain.Root); err != nil {
		return fmt.Errorf("root: %w", err)
	}
	if err := authority.Validate(chain.Leaf); err != nil {
		return fmt.Errorf("leaf: %w", err)
	}
	if chain.Root.Parent != nil {
		return errors.New("root must be self-asserted")
	}
	if chain.Root.Subject != authorityRootSubject {
		return fmt.Errorf("root subject %q is not %q", chain.Root.Subject, authorityRootSubject)
	}
	if chain.Root.Status != authority.StatusActive {
		return errors.New("root status is not active")
	}
	if chain.Leaf.Status != authority.StatusActive {
		return errors.New("leaf status is not active")
	}
	if !slices.Contains(chain.Root.Capabilities, authority.CapabilityDelegate) {
		return errors.New("root lacks the delegate capability")
	}
	return nil
}

// verifyAuthorityProofs verifies both proofs under the org-root public key.
func (a *Auth) verifyAuthorityProofs(chain AuthorityChain) error {
	pub := a.AuthorityRootPublicKey()
	if pub == nil {
		return errors.New("authority root public key is unavailable")
	}
	if err := authority.VerifyAuthorityProof(chain.Root, pub); err != nil {
		return fmt.Errorf("root proof: %w", err)
	}
	if err := authority.VerifyAuthorityProof(chain.Leaf, pub); err != nil {
		return fmt.Errorf("leaf proof: %w", err)
	}
	return nil
}

// verifyAuthorityLink binds the leaf to the root hash and subject, and checks
// the subset relation.
func verifyAuthorityLink(chain AuthorityChain, subject string) error {
	rootHash, err := authority.CanonicalHash(chain.Root)
	if err != nil {
		return fmt.Errorf("root hash: %w", err)
	}
	if chain.Leaf.Parent == nil {
		return errors.New("leaf has no parent")
	}
	if want := hex.EncodeToString(rootHash[:]); *chain.Leaf.Parent != want {
		return errors.New("leaf parent does not match the root hash")
	}
	if chain.Leaf.Subject != subject {
		return fmt.Errorf("leaf subject %q is not %q", chain.Leaf.Subject, subject)
	}
	if err := delegation.VerifySubset(chain.Leaf, chain.Root); err != nil {
		return fmt.Errorf("leaf subset: %w", err)
	}
	return nil
}

// verifyAuthorityWindow requires both validity windows to cover now.
func verifyAuthorityWindow(chain AuthorityChain, now time.Time) error {
	if err := verifyValidityWindow("root", chain.Root.Validity, now); err != nil {
		return err
	}
	return verifyValidityWindow("leaf", chain.Leaf.Validity, now)
}

func verifyValidityWindow(name string, validity authority.Validity, now time.Time) error {
	if now.Before(validity.NotBefore) {
		return fmt.Errorf("%s authority is not yet valid", name)
	}
	if now.After(validity.NotAfter) {
		return fmt.Errorf("%s authority has expired", name)
	}
	return nil
}

// verifyAuthorityLiveCapabilities enforces the dynamic half of the chain: the
// subject is active, the leaf does not outlive the token TTL policy, and every
// leaf capability is still granted by the subject's live role.
func (a *Auth) verifyAuthorityLiveCapabilities(ctx context.Context, chain AuthorityChain, subject string, now time.Time) error {
	if a.degraded.Load() {
		return errors.New("live role authority is degraded")
	}
	if chain.Leaf.Validity.NotAfter.After(now.Add(a.ttl)) {
		return errors.New("leaf validity exceeds the token TTL policy")
	}
	user, err := a.store.GetUser(ctx, subject)
	if err != nil {
		return fmt.Errorf("load subject: %w", err)
	}
	if Status(user.Status) != StatusActive {
		return errors.New("subject is not active")
	}
	return capabilitiesCoveredByRole(a.Capabilities(user.Role), chain.Leaf.Capabilities)
}

// capabilitiesCoveredByRole reports whether the role's live capability strings
// cover every leaf capability under the same wildcard semantics as RoleSet:
// "*" covers everything, "ns:*" covers its namespace, and an exact grant covers
// itself.
func capabilitiesCoveredByRole(roleCapabilities []string, leafCapabilities []authority.Capability) error {
	granted := make(map[string]struct{}, len(roleCapabilities))
	for _, raw := range roleCapabilities {
		granted[strings.TrimSpace(raw)] = struct{}{}
	}
	for _, capability := range leafCapabilities {
		if !roleGrantsCapability(granted, capability) {
			return fmt.Errorf("leaf capability %q is not granted by the current role", roleCapabilityString(capability))
		}
	}
	return nil
}

func roleGrantsCapability(granted map[string]struct{}, capability authority.Capability) bool {
	if _, ok := granted["*"]; ok {
		return true
	}
	if capability.Namespace == "*" {
		// A bare wildcard leaf is only covered by a bare "*" grant (checked above).
		if capability.Name == "*" {
			return false
		}
		_, ok := granted[roleCapabilityString(capability)]
		return ok
	}
	if _, ok := granted[roleCapabilityString(capability)]; ok {
		return true
	}
	_, ok := granted[capability.Namespace+":*"]
	return ok
}
