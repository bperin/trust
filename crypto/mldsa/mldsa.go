// Package mldsa provides ML-DSA digital signatures as specified in [FIPS 204].
package mldsa

import (
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/asn1"
	"encoding/hex"
	"errors"
	"fmt"

	"github.com/cloudflare/circl/sign"
	"github.com/cloudflare/circl/sign/mldsa/mldsa44"
	"github.com/cloudflare/circl/sign/mldsa/mldsa65"
	"github.com/cloudflare/circl/sign/mldsa/mldsa87"
)

// ParameterSet identifies an ML-DSA parameter set.
type ParameterSet int

// ML-DSA parameter sets.
const (
	ParameterSet44 ParameterSet = 44
	ParameterSet65 ParameterSet = 65
	ParameterSet87 ParameterSet = 87
)

// SeedSize is the length of the private key seed in bytes.
const SeedSize = 32

// Errors returned by ML-DSA operations.
var (
	ErrInvalidKey = errors.New("mldsa: invalid key length")
)

// PrivateKey is an ML-DSA private key bound to its parameter set.
type PrivateKey struct {
	params ParameterSet
	seed   [SeedSize]byte
	key    any
	pub    *PublicKey
}

// PublicKey is an ML-DSA public key bound to its parameter set.
type PublicKey struct {
	params ParameterSet
	key    any
}

// GenerateKey44 generates an ML-DSA-44 key pair using crypto/rand.
func GenerateKey44() (*PrivateKey, *PublicKey, error) {
	pub, priv, err := mldsa44.GenerateKey(rand.Reader)
	if err != nil {
		return nil, nil, err
	}
	seed, err := parseSeed(priv.Seed())
	if err != nil {
		return nil, nil, err
	}
	wrapped := wrapPrivateKey(ParameterSet44, seed, priv, pub)
	return wrapped, wrapped.pub, nil
}

// GenerateKey65 generates an ML-DSA-65 key pair using crypto/rand.
func GenerateKey65() (*PrivateKey, *PublicKey, error) {
	pub, priv, err := mldsa65.GenerateKey(rand.Reader)
	if err != nil {
		return nil, nil, err
	}
	seed, err := parseSeed(priv.Seed())
	if err != nil {
		return nil, nil, err
	}
	wrapped := wrapPrivateKey(ParameterSet65, seed, priv, pub)
	return wrapped, wrapped.pub, nil
}

// GenerateKey87 generates an ML-DSA-87 key pair using crypto/rand.
func GenerateKey87() (*PrivateKey, *PublicKey, error) {
	pub, priv, err := mldsa87.GenerateKey(rand.Reader)
	if err != nil {
		return nil, nil, err
	}
	seed, err := parseSeed(priv.Seed())
	if err != nil {
		return nil, nil, err
	}
	wrapped := wrapPrivateKey(ParameterSet87, seed, priv, pub)
	return wrapped, wrapped.pub, nil
}

// NewPrivateKey44 derives an ML-DSA-44 private key from a 32-byte seed.
func NewPrivateKey44(seed []byte) (*PrivateKey, error) {
	s, err := parseSeed(seed)
	if err != nil {
		return nil, err
	}
	pub, priv := mldsa44.NewKeyFromSeed(s)
	return wrapPrivateKey(ParameterSet44, s, priv, pub), nil
}

// NewPrivateKey65 derives an ML-DSA-65 private key from a 32-byte seed.
func NewPrivateKey65(seed []byte) (*PrivateKey, error) {
	s, err := parseSeed(seed)
	if err != nil {
		return nil, err
	}
	pub, priv := mldsa65.NewKeyFromSeed(s)
	return wrapPrivateKey(ParameterSet65, s, priv, pub), nil
}

// NewPrivateKey87 derives an ML-DSA-87 private key from a 32-byte seed.
func NewPrivateKey87(seed []byte) (*PrivateKey, error) {
	s, err := parseSeed(seed)
	if err != nil {
		return nil, err
	}
	pub, priv := mldsa87.NewKeyFromSeed(s)
	return wrapPrivateKey(ParameterSet87, s, priv, pub), nil
}

// NewPublicKey44 parses a raw ML-DSA-44 public key.
func NewPublicKey44(encoded []byte) (*PublicKey, error) {
	key := new(mldsa44.PublicKey)
	if err := key.UnmarshalBinary(encoded); err != nil {
		return nil, fmt.Errorf("%w: %w", ErrInvalidKey, err)
	}
	return &PublicKey{params: ParameterSet44, key: key}, nil
}

// NewPublicKey65 parses a raw ML-DSA-65 public key.
func NewPublicKey65(encoded []byte) (*PublicKey, error) {
	key := new(mldsa65.PublicKey)
	if err := key.UnmarshalBinary(encoded); err != nil {
		return nil, fmt.Errorf("%w: %w", ErrInvalidKey, err)
	}
	return &PublicKey{params: ParameterSet65, key: key}, nil
}

// NewPublicKey87 parses a raw ML-DSA-87 public key.
func NewPublicKey87(encoded []byte) (*PublicKey, error) {
	key := new(mldsa87.PublicKey)
	if err := key.UnmarshalBinary(encoded); err != nil {
		return nil, fmt.Errorf("%w: %w", ErrInvalidKey, err)
	}
	return &PublicKey{params: ParameterSet87, key: key}, nil
}

// NewPublicKey parses a raw public key for p.
func (p ParameterSet) NewPublicKey(encoded []byte) (*PublicKey, error) {
	switch p {
	case ParameterSet44:
		return NewPublicKey44(encoded)
	case ParameterSet65:
		return NewPublicKey65(encoded)
	case ParameterSet87:
		return NewPublicKey87(encoded)
	default:
		return nil, fmt.Errorf("%w: unsupported parameter set %d", ErrInvalidKey, int(p))
	}
}

// NewPrivateKey derives a private key from a 32-byte seed for p.
func (p ParameterSet) NewPrivateKey(seed []byte) (*PrivateKey, error) {
	switch p {
	case ParameterSet44:
		return NewPrivateKey44(seed)
	case ParameterSet65:
		return NewPrivateKey65(seed)
	case ParameterSet87:
		return NewPrivateKey87(seed)
	default:
		return nil, fmt.Errorf("%w: unsupported parameter set %d", ErrInvalidKey, int(p))
	}
}

// parseSeed copies a 32-byte private key seed, rejecting any other length.
func parseSeed(seed []byte) (*[SeedSize]byte, error) {
	if len(seed) != SeedSize {
		return nil, fmt.Errorf("%w: seed length %d, want %d", ErrInvalidKey, len(seed), SeedSize)
	}
	var out [SeedSize]byte
	copy(out[:], seed)
	return &out, nil
}

// wrapPrivateKey couples a circl private key with its seed, parameter set, and public wrapper.
func wrapPrivateKey(params ParameterSet, seed *[SeedSize]byte, key, pubKey any) *PrivateKey {
	pub := &PublicKey{params: params, key: pubKey}
	return &PrivateKey{params: params, seed: *seed, key: key, pub: pub}
}

// ParameterSet returns the parameter set bound to the private key.
func (priv *PrivateKey) ParameterSet() ParameterSet {
	if priv == nil {
		return 0
	}
	return priv.params
}

// ParameterSet returns the parameter set bound to the public key.
func (pub *PublicKey) ParameterSet() ParameterSet {
	if pub == nil {
		return 0
	}
	return pub.params
}

// Public returns the public key paired with priv.
func (priv *PrivateKey) Public() *PublicKey {
	if priv == nil {
		return nil
	}
	return priv.pub
}

// Bytes returns a copy of the 32-byte seed that derives priv.
func (priv *PrivateKey) Bytes() []byte {
	if priv == nil || priv.key == nil {
		return nil
	}
	return append([]byte(nil), priv.seed[:]...)
}

// Bytes returns a copy of the raw public key encoding.
func (pub *PublicKey) Bytes() []byte {
	if pub == nil || pub.key == nil {
		return nil
	}
	switch key := pub.key.(type) {
	case *mldsa44.PublicKey:
		return key.Bytes()
	case *mldsa65.PublicKey:
		return key.Bytes()
	case *mldsa87.PublicKey:
		return key.Bytes()
	default:
		return nil
	}
}

// Sign produces a deterministic ML-DSA signature over msg with an empty context [FIPS 204].
func (priv *PrivateKey) Sign(msg []byte) []byte {
	if priv == nil || priv.key == nil {
		return nil
	}
	switch key := priv.key.(type) {
	case *mldsa44.PrivateKey:
		sig := make([]byte, mldsa44.SignatureSize)
		if err := mldsa44.SignTo(key, msg, nil, false, sig); err != nil {
			return nil
		}
		return sig
	case *mldsa65.PrivateKey:
		sig := make([]byte, mldsa65.SignatureSize)
		if err := mldsa65.SignTo(key, msg, nil, false, sig); err != nil {
			return nil
		}
		return sig
	case *mldsa87.PrivateKey:
		sig := make([]byte, mldsa87.SignatureSize)
		if err := mldsa87.SignTo(key, msg, nil, false, sig); err != nil {
			return nil
		}
		return sig
	default:
		return nil
	}
}

// Verify reports whether sig is a valid ML-DSA signature over msg with an empty context [FIPS 204].
func (pub *PublicKey) Verify(sig, msg []byte) bool {
	if pub == nil || pub.key == nil {
		return false
	}
	switch key := pub.key.(type) {
	case *mldsa44.PublicKey:
		return len(sig) == mldsa44.SignatureSize && mldsa44.Verify(key, msg, nil, sig)
	case *mldsa65.PublicKey:
		return len(sig) == mldsa65.SignatureSize && mldsa65.Verify(key, msg, nil, sig)
	case *mldsa87.PublicKey:
		return len(sig) == mldsa87.SignatureSize && mldsa87.Verify(key, msg, nil, sig)
	default:
		return false
	}
}

// Redact returns a truncated private-key fingerprint safe for logging.
func (priv *PrivateKey) Redact() string {
	if priv == nil || priv.key == nil {
		return ""
	}
	sum := sha256.Sum256(priv.seed[:])
	return hex.EncodeToString(sum[:4]) + "..."
}

// Redact returns a truncated public-key fingerprint safe for logging.
func (pub *PublicKey) Redact() string {
	raw := pub.Bytes()
	if raw == nil {
		return ""
	}
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:4]) + "..."
}

// Equal reports whether priv and other have the same parameter set and seed in constant time.
func (priv *PrivateKey) Equal(other *PrivateKey) bool {
	if priv == nil || other == nil || priv.key == nil || other.key == nil || priv.params != other.params {
		return false
	}
	return subtle.ConstantTimeCompare(priv.seed[:], other.seed[:]) == 1
}

// Equal reports whether pub and other encode the same public key in constant time.
func (pub *PublicKey) Equal(other *PublicKey) bool {
	if pub == nil || other == nil || pub.key == nil || other.key == nil || pub.params != other.params {
		return false
	}
	return subtle.ConstantTimeCompare(pub.Bytes(), other.Bytes()) == 1
}

// OID returns the id-ml-dsa object identifier for p [RFC 9881], or nil for an unknown set.
func (p ParameterSet) OID() asn1.ObjectIdentifier {
	switch p {
	case ParameterSet44:
		return schemeOID(mldsa44.Scheme())
	case ParameterSet65:
		return schemeOID(mldsa65.Scheme())
	case ParameterSet87:
		return schemeOID(mldsa87.Scheme())
	default:
		return nil
	}
}

// schemeOID reads the OID that circl's concrete ML-DSA scheme exposes beyond sign.Scheme.
func schemeOID(s sign.Scheme) asn1.ObjectIdentifier {
	withOID, ok := s.(interface{ Oid() asn1.ObjectIdentifier })
	if !ok {
		return nil
	}
	return withOID.Oid()
}
