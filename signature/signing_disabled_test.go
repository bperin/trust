package signature

import (
	"context"
	"crypto"
	"errors"
	"testing"

	"github.com/bperin/trust/crypto/rsa"
)

// rsaPKCS1Case pairs an RS* algorithm with the hash bound to its PKCS1v1.5 key.
type rsaPKCS1Case struct {
	name string
	alg  Algorithm
	hash crypto.Hash
}

// rsaPKCS1Cases lists every verify-only RS* algorithm.
var rsaPKCS1Cases = []rsaPKCS1Case{
	{"RS256", AlgorithmRS256, crypto.SHA256},
	{"RS384", AlgorithmRS384, crypto.SHA384},
	{"RS512", AlgorithmRS512, crypto.SHA512},
}

// pkcs1KeyForHash returns the pooled PKCS1 private key rebound to hash.
func pkcs1KeyForHash(t *testing.T, hash crypto.Hash) *rsa.PKCS1PrivateKey {
	t.Helper()

	base, ok := pooledRSAKey(t, AlgorithmRS256).priv.(*rsa.PKCS1PrivateKey)
	if !ok {
		t.Fatalf("pooled RS256 key = %T, want *rsa.PKCS1PrivateKey", pooledRSAKey(t, AlgorithmRS256).priv)
	}
	key, err := rsa.NewPKCS1PrivateKey(base.StdKey(), hash)
	if err != nil {
		t.Fatalf("rsa.NewPKCS1PrivateKey(%s): %v", hash, err)
	}
	return key
}

// TestAlgorithmValuesPinned verifies the append-only Algorithm integers never shift on the wire.
func TestAlgorithmValuesPinned(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name string
		alg  Algorithm
		want int
	}{
		{"EdDSA", AlgorithmEdDSA, 1},
		{"ES256K", AlgorithmES256K, 2},
		{"ES256", AlgorithmES256, 3},
		{"ES384", AlgorithmES384, 4},
		{"PS256", AlgorithmPS256, 5},
		{"PS384", AlgorithmPS384, 6},
		{"PS512", AlgorithmPS512, 7},
		{"RS256", AlgorithmRS256, 8},
		{"RS384", AlgorithmRS384, 9},
		{"RS512", AlgorithmRS512, 10},
		{"ML-DSA-44", AlgorithmMLDSA44, 11},
		{"ML-DSA-65", AlgorithmMLDSA65, 12},
		{"ML-DSA-87", AlgorithmMLDSA87, 13},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			if got := int(tt.alg); got != tt.want {
				t.Errorf("int(%s) = %d, want %d", tt.name, got, tt.want)
			}
		})
	}
}

// TestCanSign verifies RS256, RS384, and RS512 are verify-only while every other registered algorithm may sign.
func TestCanSign(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name string
		alg  Algorithm
		want bool
	}{
		{"EdDSA", AlgorithmEdDSA, true},
		{"ES256K", AlgorithmES256K, true},
		{"ES256", AlgorithmES256, true},
		{"ES384", AlgorithmES384, true},
		{"PS256", AlgorithmPS256, true},
		{"PS384", AlgorithmPS384, true},
		{"PS512", AlgorithmPS512, true},
		{"RS256", AlgorithmRS256, false},
		{"RS384", AlgorithmRS384, false},
		{"RS512", AlgorithmRS512, false},
		{"ML-DSA-44", AlgorithmMLDSA44, true},
		{"ML-DSA-65", AlgorithmMLDSA65, true},
		{"ML-DSA-87", AlgorithmMLDSA87, true},
		{"zero", Algorithm(0), false},
		{"unregistered", Algorithm(999), false},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			if got := CanSign(tt.alg); got != tt.want {
				t.Errorf("CanSign(%s) = %v, want %v", tt.name, got, tt.want)
			}
		})
	}
}

// TestNewLocalSigner_RejectsRSAPKCS1 verifies an RS* private key cannot construct a signer.
func TestNewLocalSigner_RejectsRSAPKCS1(t *testing.T) {
	t.Parallel()

	for _, tt := range rsaPKCS1Cases {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			key := pkcs1KeyForHash(t, tt.hash)
			if got, err := AlgorithmForPrivateKey(key); err != nil || got != tt.alg {
				t.Fatalf("AlgorithmForPrivateKey(%s) = (%v, %v), want (%v, nil)", tt.name, got, err, tt.alg)
			}

			signer, err := NewLocalSigner(key)
			if signer != nil {
				t.Errorf("NewLocalSigner(%s) signer = %T, want nil", tt.name, signer)
			}
			if !errors.Is(err, ErrSigningDisabled) {
				t.Errorf("NewLocalSigner(%s) err = %v, want errors.Is(_, ErrSigningDisabled)", tt.name, err)
			}
		})
	}
}

// TestSign_RSAPKCS1Disabled verifies the Sign dispatch rejects RS* even with a matching PKCS1 private key.
func TestSign_RSAPKCS1Disabled(t *testing.T) {
	t.Parallel()

	msg := []byte("rsa-pkcs1 signing must be disabled")
	for _, tt := range rsaPKCS1Cases {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			key := pkcs1KeyForHash(t, tt.hash)
			sig, err := Sign(tt.alg, key, msg)
			if sig != nil {
				t.Errorf("Sign(%s) sig = %x, want nil", tt.name, sig)
			}
			if !errors.Is(err, ErrSigningDisabled) {
				t.Errorf("Sign(%s) err = %v, want errors.Is(_, ErrSigningDisabled)", tt.name, err)
			}
		})
	}
}

// TestVerify_RSAPKCS1LegacySignatures verifies signatures issued before RS* became verify-only still verify.
func TestVerify_RSAPKCS1LegacySignatures(t *testing.T) {
	t.Parallel()

	msg := []byte("signature issued before RSA-PKCS1 signing was disabled")
	for _, tt := range rsaPKCS1Cases {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			key := pkcs1KeyForHash(t, tt.hash)
			sig, err := key.Sign(msg)
			if err != nil {
				t.Fatalf("rsa.PKCS1PrivateKey.Sign: %v", err)
			}

			valid, err := Verify(tt.alg, key.Public(), sig, msg)
			if err != nil {
				t.Fatalf("Verify(%s, legacy signature): %v", tt.name, err)
			}
			if !valid {
				t.Errorf("Verify(%s, legacy signature) = false, want true", tt.name)
			}

			tampered := append([]byte(nil), sig...)
			tampered[0] ^= 0xFF
			valid, err = Verify(tt.alg, key.Public(), tampered, msg)
			if err != nil {
				t.Fatalf("Verify(%s, tampered signature): %v", tt.name, err)
			}
			if valid {
				t.Errorf("Verify(%s, tampered signature) = true, want false", tt.name)
			}
		})
	}
}

// TestSignableAlgorithms_SignVerifyRoundTrip verifies EdDSA, ES256, and PS256 still sign and verify through a LocalSigner.
func TestSignableAlgorithms_SignVerifyRoundTrip(t *testing.T) {
	t.Parallel()

	digest := []byte("trust signable algorithm round-trip digest")
	tests := []struct {
		name    string
		alg     Algorithm
		keyPair func(t *testing.T) keyPair
	}{
		{"EdDSA/Ed25519", AlgorithmEdDSA, func(t *testing.T) keyPair { return generateKeyPair(t, AlgorithmEdDSA) }},
		{"ES256/ECDSA-P256", AlgorithmES256, func(t *testing.T) keyPair { return generateKeyPair(t, AlgorithmES256) }},
		{"PS256/RSA-PSS-SHA256", AlgorithmPS256, func(t *testing.T) keyPair { return pooledRSAKey(t, AlgorithmPS256) }},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			kp := tt.keyPair(t)
			signer, err := NewLocalSigner(kp.priv)
			if err != nil {
				t.Fatalf("NewLocalSigner(%s): %v", tt.name, err)
			}

			sig, err := signer.Sign(context.Background(), digest)
			if err != nil {
				t.Fatalf("Sign(%s): %v", tt.name, err)
			}
			valid, err := Verify(tt.alg, kp.pub, sig, digest)
			if err != nil {
				t.Fatalf("Verify(%s): %v", tt.name, err)
			}
			if !valid {
				t.Errorf("Verify(%s) = false, want true", tt.name)
			}
		})
	}
}
