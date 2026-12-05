// Package mldsa provides lattice-based digital signatures as specified in [FIPS 204].
package mldsa

import (
	stdmldsa "crypto/mldsa"
	"errors"
	"fmt"
)

// Parameters identify an ML-DSA parameter set.
type Parameters string

// ML-DSA parameter sets.
const (
	MLDSA44 Parameters = "ML-DSA-44"
	MLDSA65 Parameters = "ML-DSA-65"
	MLDSA87 Parameters = "ML-DSA-87"
)

// SeedSize is the length of the private key seed in bytes.
const SeedSize = stdmldsa.PrivateKeySize

// Errors returned by ML-DSA operations.
var (
	ErrInvalidParameters = errors.New("mldsa: invalid parameters")
	ErrInvalidKey        = errors.New("mldsa: invalid key")
	ErrInvalidContext    = errors.New("mldsa: context exceeds 255 bytes")
)

// PrivateKey is an ML-DSA signing key.
type PrivateKey struct {
	key *stdmldsa.PrivateKey
}

// PublicKey is an ML-DSA verification key.
type PublicKey struct {
	key *stdmldsa.PublicKey
}

// GenerateKey generates a signing key and its public verification key.
func GenerateKey(params Parameters) (*PrivateKey, *PublicKey, error) {
	native, err := nativeParameters(params)
	if err != nil {
		return nil, nil, err
	}
	key, err := stdmldsa.GenerateKey(native)
	if err != nil {
		return nil, nil, err
	}
	return &PrivateKey{key: key}, &PublicKey{key: key.PublicKey()}, nil
}

// NewPrivateKey derives a signing key from a 32-byte seed [FIPS 204].
func NewPrivateKey(params Parameters, seed []byte) (*PrivateKey, error) {
	native, err := nativeParameters(params)
	if err != nil {
		return nil, err
	}
	if len(seed) != SeedSize {
		return nil, fmt.Errorf("%w: seed length %d, want %d", ErrInvalidKey, len(seed), SeedSize)
	}
	key, err := stdmldsa.NewPrivateKey(native, seed)
	if err != nil {
		return nil, err
	}
	return &PrivateKey{key: key}, nil
}

// NewPublicKey parses a raw verification key for params [FIPS 204].
func NewPublicKey(params Parameters, encoded []byte) (*PublicKey, error) {
	native, err := nativeParameters(params)
	if err != nil {
		return nil, err
	}
	if len(encoded) != native.PublicKeySize() {
		return nil, fmt.Errorf("%w: public key length %d, want %d", ErrInvalidKey, len(encoded), native.PublicKeySize())
	}
	key, err := stdmldsa.NewPublicKey(native, encoded)
	if err != nil {
		return nil, err
	}
	return &PublicKey{key: key}, nil
}

// Public returns the verification key corresponding to priv.
func (priv *PrivateKey) Public() *PublicKey {
	if priv == nil || priv.key == nil {
		return nil
	}
	return &PublicKey{key: priv.key.PublicKey()}
}

// Bytes returns a copy of the secret seed used to derive priv.
func (priv *PrivateKey) Bytes() []byte {
	if priv == nil || priv.key == nil {
		return nil
	}
	return priv.key.Bytes()
}

// Bytes returns a copy of the raw verification key.
func (pub *PublicKey) Bytes() []byte {
	if pub == nil || pub.key == nil {
		return nil
	}
	return pub.key.Bytes()
}

// Sign produces a randomized pure signature with a context of at most 255 bytes [FIPS 204].
func (priv *PrivateKey) Sign(message []byte, context string) ([]byte, error) {
	if priv == nil || priv.key == nil {
		return nil, ErrInvalidKey
	}
	if len(context) > 255 {
		return nil, ErrInvalidContext
	}
	return priv.key.Sign(nil, message, &stdmldsa.Options{Context: context})
}

// Verify reports whether signature authenticates message and context [FIPS 204].
func (pub *PublicKey) Verify(signature, message []byte, context string) bool {
	return pub != nil && pub.key != nil && len(context) <= 255 && stdmldsa.Verify(pub.key, message, signature, &stdmldsa.Options{Context: context}) == nil
}

func nativeParameters(params Parameters) (stdmldsa.Parameters, error) {
	switch params {
	case MLDSA44:
		return stdmldsa.MLDSA44(), nil
	case MLDSA65:
		return stdmldsa.MLDSA65(), nil
	case MLDSA87:
		return stdmldsa.MLDSA87(), nil
	default:
		return stdmldsa.Parameters{}, ErrInvalidParameters
	}
}
