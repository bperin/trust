package httpauth

import (
	stded25519 "crypto/ed25519"
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/bperin/trust/auth/claims"
	"github.com/bperin/trust/auth/token"
	"github.com/bperin/trust/crypto/ed25519"
	"github.com/bperin/trust/crypto/hkdf"
)

const devHKDFInfo = "trust:httpauth:ed25519:v1"

// DevOptions configures a local-development EdDSA JWT signer and verifier.
type DevOptions struct {
	Issuer   string
	Audience []string
	TTL      time.Duration
	Now      func() time.Time
}

// DevSigner issues and verifies EdDSA Bearer JWTs using trust/auth/claims.
type DevSigner struct {
	priv *ed25519.PrivateKey
	pub  *ed25519.PublicKey
	opts DevOptions
}

// NewDevSigner derives a deterministic Ed25519 key via HKDF when secret is non-empty,
// or generates a fresh ephemeral Ed25519 keypair from crypto/rand when secret is empty.
func NewDevSigner(secret []byte, opts DevOptions) (*DevSigner, error) {
	if opts.Issuer == "" {
		opts.Issuer = "trust-dev"
	}
	if opts.TTL <= 0 {
		opts.TTL = time.Hour
	}
	var priv *ed25519.PrivateKey
	var pub *ed25519.PublicKey
	if len(secret) == 0 {
		var err error
		priv, pub, err = ed25519.GenerateKey()
		if err != nil {
			return nil, fmt.Errorf("httpauth: generate dev key: %w", err)
		}
	} else {
		seed, err := hkdf.DeriveKey(secret, nil, []byte(devHKDFInfo), stded25519.SeedSize)
		if err != nil {
			return nil, fmt.Errorf("httpauth: derive dev key: %w", err)
		}
		stdPriv := stded25519.NewKeyFromSeed(seed)
		priv, err = ed25519.NewPrivateKey(stdPriv)
		if err != nil {
			return nil, fmt.Errorf("httpauth: wrap dev private key: %w", err)
		}
		pub = priv.Public()
	}
	return &DevSigner{priv: priv, pub: pub, opts: opts}, nil
}

// Mint signs a short-lived EdDSA Bearer JWT for subject, email, and tokenVersion.
func (d *DevSigner) Mint(subject, email string, emailVerified bool, tokenVersion int64) (string, error) {
	if d == nil || d.priv == nil {
		return "", errors.New("httpauth: dev signer not initialized")
	}
	if subject == "" {
		return "", errors.New("httpauth: subject is required")
	}
	now := d.now()
	jti, err := token.Generate(token.DefaultBytes)
	if err != nil {
		return "", fmt.Errorf("httpauth: generate jti: %w", err)
	}
	extra := map[string]any{
		"email":          email,
		"email_verified": emailVerified,
		"ver":            tokenVersion,
	}
	c := claims.Claims{
		Issuer:    d.opts.Issuer,
		Subject:   subject,
		Audience:  append([]string(nil), d.opts.Audience...),
		IssuedAt:  now.Unix(),
		NotBefore: now.Unix(),
		ExpiresAt: now.Add(d.opts.TTL).Unix(),
		ID:        jti,
		Extra:     extra,
	}
	return claims.Sign(c, d.priv, claims.Options{
		Algorithm:         "EdDSA",
		AllowedAlgorithms: []string{"EdDSA"},
	})
}

// Verify checks an EdDSA Bearer JWT signed by this DevSigner and returns its Identity.
func (d *DevSigner) Verify(_ context.Context, rawToken string) (Identity, error) {
	if d == nil || d.pub == nil {
		return Identity{}, ErrUnauthenticated
	}
	verified, err := claims.Verify(rawToken, d.pub, claims.Options{
		Algorithm:         "EdDSA",
		AllowedAlgorithms: []string{"EdDSA"},
		ExpectedIssuer:    d.opts.Issuer,
		ExpectedAudience:  d.opts.Audience,
		RequiredClaims:    []string{"sub", "exp"},
		Now:               d.opts.Now,
	})
	if err != nil {
		return Identity{}, fmt.Errorf("%w: %w", ErrUnauthenticated, err)
	}
	return identityFromClaims(verified), nil
}

func (d *DevSigner) now() time.Time {
	if d.opts.Now != nil {
		return d.opts.Now()
	}
	return time.Now()
}

func identityFromClaims(c *claims.Claims) Identity {
	id := Identity{
		Subject:   c.Subject,
		Issuer:    c.Issuer,
		Audience:  append([]string(nil), c.Audience...),
		ExpiresAt: time.Unix(c.ExpiresAt, 0),
		Claims:    c.Extra,
	}
	if c.Extra == nil {
		return id
	}
	if v, ok := c.Extra["email"].(string); ok {
		id.Email = v
	}
	if v, ok := c.Extra["email_verified"].(bool); ok {
		id.EmailVerified = v
	}
	if v, ok := c.Extra["ver"].(float64); ok {
		id.TokenVersion = int64(v)
	}
	return id
}
