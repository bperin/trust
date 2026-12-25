package webauthn

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"fmt"

	"github.com/fxamacker/cbor/v2"
)

const (
	coseKeyTypeOKP = 1
	coseKeyTypeEC2 = 2

	coseAlgES256 = -7
	coseAlgEdDSA = -8

	coseCurveP256    = 1
	coseCurveEd25519 = 6

	p256CoordinateSize = 32
)

// coseKey holds the COSE_Key parameters accepted for WebAuthn credential public keys [RFC 9052].
type coseKey struct {
	KeyType   int64  `cbor:"1,keyasint"`
	Algorithm int64  `cbor:"3,keyasint"`
	Curve     int64  `cbor:"-1,keyasint"`
	X         []byte `cbor:"-2,keyasint"`
	Y         []byte `cbor:"-3,keyasint"`
}

func parseCOSEPublicKey(raw []byte) (crypto.PublicKey, error) {
	var key coseKey
	if err := cbor.Unmarshal(raw, &key); err != nil {
		return nil, fmt.Errorf("%w: COSE key: %v", ErrMalformed, err)
	}
	if key.KeyType == 0 || key.Algorithm == 0 {
		return nil, fmt.Errorf("%w: COSE key missing kty or alg", ErrMalformed)
	}
	switch {
	case key.KeyType == coseKeyTypeEC2 && key.Curve == coseCurveP256 && key.Algorithm == coseAlgES256:
		return parseP256PublicKey(key.X, key.Y)
	case key.KeyType == coseKeyTypeOKP && key.Curve == coseCurveEd25519 && key.Algorithm == coseAlgEdDSA:
		return parseEd25519PublicKey(key.X)
	default:
		return nil, fmt.Errorf("%w: kty=%d alg=%d crv=%d", ErrUnsupportedAlgorithm, key.KeyType, key.Algorithm, key.Curve)
	}
}

func parseP256PublicKey(x, y []byte) (crypto.PublicKey, error) {
	if len(x) != p256CoordinateSize || len(y) != p256CoordinateSize {
		return nil, fmt.Errorf("%w: P-256 coordinates are %d and %d bytes, want %d each", ErrMalformed, len(x), len(y), p256CoordinateSize)
	}
	uncompressed := make([]byte, 0, 1+2*p256CoordinateSize)
	uncompressed = append(uncompressed, 0x04)
	uncompressed = append(uncompressed, x...)
	uncompressed = append(uncompressed, y...)
	publicKey, err := ecdsa.ParseUncompressedPublicKey(elliptic.P256(), uncompressed)
	if err != nil {
		return nil, fmt.Errorf("%w: P-256 public key: %v", ErrMalformed, err)
	}
	return publicKey, nil
}

func parseEd25519PublicKey(x []byte) (crypto.PublicKey, error) {
	if len(x) != ed25519.PublicKeySize {
		return nil, fmt.Errorf("%w: Ed25519 public key is %d bytes, want %d", ErrMalformed, len(x), ed25519.PublicKeySize)
	}
	return ed25519.PublicKey(append([]byte(nil), x...)), nil
}
