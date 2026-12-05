// Package mlkem provides key encapsulation as specified in [FIPS 203].
package mlkem

import (
	"crypto/rand"
	"errors"
	"fmt"

	"github.com/cloudflare/circl/kem"
	"github.com/cloudflare/circl/kem/mlkem/mlkem1024"
	"github.com/cloudflare/circl/kem/mlkem/mlkem512"
	"github.com/cloudflare/circl/kem/mlkem/mlkem768"
)

// Parameters identify an ML-KEM parameter set.
type Parameters string

// ML-KEM parameter sets.
const (
	MLKEM512  Parameters = "ML-KEM-512"
	MLKEM768  Parameters = "ML-KEM-768"
	MLKEM1024 Parameters = "ML-KEM-1024"
)

// SeedSize is the length of the private key seed in bytes.
const SeedSize = 64

// Errors returned by ML-KEM operations.
var (
	ErrInvalidParameters = errors.New("mlkem: invalid parameters")
	ErrInvalidKey        = errors.New("mlkem: invalid key")
	ErrInvalidCiphertext = errors.New("mlkem: invalid ciphertext length")
)

// PrivateKey is an ML-KEM decapsulation key.
type PrivateKey struct {
	key  kem.PrivateKey
	seed *[SeedSize]byte
}

// PublicKey is an ML-KEM encapsulation key.
type PublicKey struct {
	key kem.PublicKey
}

// GenerateKey generates a decapsulation key and its public encapsulation key.
func GenerateKey(params Parameters) (*PrivateKey, *PublicKey, error) {
	var seed [SeedSize]byte
	defer clear(seed[:])
	if _, err := rand.Read(seed[:]); err != nil {
		return nil, nil, err
	}
	priv, err := NewPrivateKey(params, seed[:])
	if err != nil {
		return nil, nil, err
	}
	return priv, priv.Public(), nil
}

// NewPrivateKey derives a decapsulation key from a 64-byte d || z seed [FIPS 203].
func NewPrivateKey(params Parameters, seed []byte) (*PrivateKey, error) {
	scheme, err := schemeFor(params)
	if err != nil {
		return nil, err
	}
	if len(seed) != SeedSize {
		return nil, fmt.Errorf("%w: seed length %d, want %d", ErrInvalidKey, len(seed), SeedSize)
	}
	owned := [SeedSize]byte(seed)
	_, priv := scheme.DeriveKeyPair(owned[:])
	return &PrivateKey{key: priv, seed: &owned}, nil
}

// NewPublicKey parses and validates the raw encapsulation key for params [FIPS 203].
func NewPublicKey(params Parameters, encoded []byte) (*PublicKey, error) {
	scheme, err := schemeFor(params)
	if err != nil {
		return nil, err
	}
	key, err := scheme.UnmarshalBinaryPublicKey(encoded)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrInvalidKey, err)
	}
	return &PublicKey{key: key}, nil
}

// Public returns the encapsulation key corresponding to priv.
func (priv *PrivateKey) Public() *PublicKey {
	if priv == nil || priv.key == nil {
		return nil
	}
	return &PublicKey{key: priv.key.Public()}
}

// Bytes returns a copy of the secret seed used to derive priv.
func (priv *PrivateKey) Bytes() []byte {
	if priv == nil || priv.seed == nil {
		return nil
	}
	return append([]byte(nil), priv.seed[:]...)
}

// Bytes returns a copy of the raw encapsulation key.
func (pub *PublicKey) Bytes() []byte {
	if pub == nil || pub.key == nil {
		return nil
	}
	encoded, _ := pub.key.MarshalBinary()
	return encoded
}

// Encapsulate returns a ciphertext and a fresh 32-byte shared secret [FIPS 203].
func (pub *PublicKey) Encapsulate() (ciphertext, sharedSecret []byte, err error) {
	if pub == nil || pub.key == nil {
		return nil, nil, ErrInvalidKey
	}
	return pub.key.Scheme().Encapsulate(pub.key)
}

// Decapsulate returns a 32-byte secret, using implicit rejection for invalid ciphertexts of the expected length [FIPS 203].
func (priv *PrivateKey) Decapsulate(ciphertext []byte) ([]byte, error) {
	if priv == nil || priv.key == nil {
		return nil, ErrInvalidKey
	}
	scheme := priv.key.Scheme()
	if len(ciphertext) != scheme.CiphertextSize() {
		return nil, fmt.Errorf("%w: got %d, want %d", ErrInvalidCiphertext, len(ciphertext), scheme.CiphertextSize())
	}
	return scheme.Decapsulate(priv.key, ciphertext)
}

func schemeFor(params Parameters) (kem.Scheme, error) {
	switch params {
	case MLKEM512:
		return mlkem512.Scheme(), nil
	case MLKEM768:
		return mlkem768.Scheme(), nil
	case MLKEM1024:
		return mlkem1024.Scheme(), nil
	default:
		return nil, ErrInvalidParameters
	}
}
