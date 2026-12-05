// Package slhdsa provides stateless hash-based digital signatures as specified in [FIPS 205].
package slhdsa

import (
	"bytes"
	"crypto/rand"
	"crypto/subtle"
	"errors"
	"fmt"

	circl "github.com/cloudflare/circl/sign/slhdsa"
)

// Parameters identify an SLH-DSA parameter set.
type Parameters string

// SLH-DSA parameter sets.
const (
	SHA2_128s  Parameters = "SLH-DSA-SHA2-128s"
	SHA2_128f  Parameters = "SLH-DSA-SHA2-128f"
	SHA2_192s  Parameters = "SLH-DSA-SHA2-192s"
	SHA2_192f  Parameters = "SLH-DSA-SHA2-192f"
	SHA2_256s  Parameters = "SLH-DSA-SHA2-256s"
	SHA2_256f  Parameters = "SLH-DSA-SHA2-256f"
	SHAKE_128s Parameters = "SLH-DSA-SHAKE-128s"
	SHAKE_128f Parameters = "SLH-DSA-SHAKE-128f"
	SHAKE_192s Parameters = "SLH-DSA-SHAKE-192s"
	SHAKE_192f Parameters = "SLH-DSA-SHAKE-192f"
	SHAKE_256s Parameters = "SLH-DSA-SHAKE-256s"
	SHAKE_256f Parameters = "SLH-DSA-SHAKE-256f"
)

// Errors returned by SLH-DSA operations.
var (
	ErrInvalidParameters = errors.New("slhdsa: invalid parameters")
	ErrInvalidKey        = errors.New("slhdsa: invalid key")
	ErrInvalidContext    = errors.New("slhdsa: context exceeds 255 bytes")
)

// PrivateKey is an SLH-DSA signing key.
type PrivateKey struct {
	key *circl.PrivateKey
}

// PublicKey is an SLH-DSA verification key.
type PublicKey struct {
	key *circl.PublicKey
}

// GenerateKey generates a signing key and its public verification key.
func GenerateKey(params Parameters) (*PrivateKey, *PublicKey, error) {
	id, err := circl.IDByName(string(params))
	if err != nil {
		return nil, nil, ErrInvalidParameters
	}
	pub, priv, err := circl.GenerateKey(rand.Reader, id)
	if err != nil {
		return nil, nil, err
	}
	return &PrivateKey{key: &priv}, &PublicKey{key: &pub}, nil
}

// NewPrivateKey restores a raw signing key and checks its stored public root [FIPS 205].
func NewPrivateKey(params Parameters, encoded []byte) (*PrivateKey, error) {
	id, err := circl.IDByName(string(params))
	if err != nil {
		return nil, ErrInvalidParameters
	}
	scheme := id.Scheme()
	if len(encoded) != scheme.PrivateKeySize() {
		return nil, fmt.Errorf("%w: got %d bytes, want %d", ErrInvalidKey, len(encoded), scheme.PrivateKeySize())
	}

	n := scheme.PublicKeySize() / 2
	// CIRCL consumes the saved SK.seed, SK.prf and PK.seed in wire order.
	pub, key, err := circl.GenerateKey(bytes.NewReader(encoded[:3*n]), id)
	if err != nil {
		return nil, fmt.Errorf("slhdsa: regenerate private key: %w", err)
	}
	publicBytes, err := pub.MarshalBinary()
	if err != nil {
		return nil, fmt.Errorf("slhdsa: encode regenerated public key: %w", err)
	}
	if subtle.ConstantTimeCompare(publicBytes, encoded[2*n:]) != 1 {
		return nil, fmt.Errorf("%w: public root does not match stored seeds", ErrInvalidKey)
	}
	return &PrivateKey{key: &key}, nil
}

// NewPublicKey parses raw PK.seed || PK.root for params [FIPS 205].
func NewPublicKey(params Parameters, encoded []byte) (*PublicKey, error) {
	id, err := circl.IDByName(string(params))
	if err != nil {
		return nil, ErrInvalidParameters
	}
	key := circl.PublicKey{ID: id}
	if err := key.UnmarshalBinary(encoded); err != nil {
		return nil, fmt.Errorf("%w: %w", ErrInvalidKey, err)
	}
	return &PublicKey{key: &key}, nil
}

// Public returns the verification key stored in priv.
func (priv *PrivateKey) Public() *PublicKey {
	if priv == nil || priv.key == nil {
		return nil
	}
	pub := priv.key.PublicKey()
	return &PublicKey{key: &pub}
}

// Bytes returns a copy of the raw secret key.
func (priv *PrivateKey) Bytes() []byte {
	if priv == nil || priv.key == nil {
		return nil
	}
	encoded, _ := priv.key.MarshalBinary()
	return encoded
}

// Bytes returns a copy of the raw verification key.
func (pub *PublicKey) Bytes() []byte {
	if pub == nil || pub.key == nil {
		return nil
	}
	encoded, _ := pub.key.MarshalBinary()
	return encoded
}

// Sign produces a randomized pure signature with a context of at most 255 bytes [FIPS 205].
func (priv *PrivateKey) Sign(message []byte, context string) ([]byte, error) {
	if priv == nil || priv.key == nil {
		return nil, ErrInvalidKey
	}
	if len(context) > 255 {
		return nil, ErrInvalidContext
	}
	return circl.SignRandomized(priv.key, rand.Reader, circl.NewMessage(message), []byte(context))
}

// Verify reports whether signature authenticates message and context [FIPS 205].
func (pub *PublicKey) Verify(signature, message []byte, context string) bool {
	return pub != nil && pub.key != nil && len(context) <= 255 && len(signature) == pub.key.ID.Scheme().SignatureSize() &&
		circl.Verify(pub.key, circl.NewMessage(message), signature, []byte(context))
}
