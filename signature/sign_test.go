package signature

import (
	"bytes"
	"crypto"
	"crypto/elliptic"
	"errors"
	"testing"

	"github.com/bperin/trust/crypto/ecdsa"
	"github.com/bperin/trust/crypto/ed25519"
	"github.com/bperin/trust/crypto/rsa"
)

// TestSignDeterministic verifies that deterministic algorithms
// (Ed25519, the RSA-PKCS1v1.5 primitive) produce the same signature
// for the same key and message.
func TestSignDeterministic(t *testing.T) {
	msg := []byte("hello world")

	t.Run("EdDSA", func(t *testing.T) {
		priv, _, err := ed25519.GenerateKey()
		if err != nil {
			t.Fatalf("ed25519.GenerateKey: %v", err)
		}
		sig1, err := Sign(AlgorithmEdDSA, priv, msg)
		if err != nil {
			t.Fatalf("Sign1: %v", err)
		}
		sig2, err := Sign(AlgorithmEdDSA, priv, msg)
		if err != nil {
			t.Fatalf("Sign2: %v", err)
		}
		if !bytes.Equal(sig1, sig2) {
			t.Error("EdDSA signatures are not deterministic")
		}
	})

	t.Run("RS256", func(t *testing.T) {
		priv, _, err := rsa.GeneratePKCS1Key(2048, crypto.SHA256)
		if err != nil {
			t.Fatalf("rsa.GeneratePKCS1Key: %v", err)
		}
		sig1, err := priv.Sign(msg)
		if err != nil {
			t.Fatalf("Sign1: %v", err)
		}
		sig2, err := priv.Sign(msg)
		if err != nil {
			t.Fatalf("Sign2: %v", err)
		}
		if !bytes.Equal(sig1, sig2) {
			t.Error("RS256 signatures are not deterministic")
		}
		if _, err := Sign(AlgorithmRS256, priv, msg); !errors.Is(err, ErrSigningDisabled) {
			t.Errorf("Sign(RS256) err = %v, want ErrSigningDisabled", err)
		}
	})
}

// TestSignNonDeterministic verifies that randomized algorithms
// (ECDSA, RSA-PSS) produce different signatures for the same key
// and message, but both verify.
func TestSignNonDeterministic(t *testing.T) {
	msg := []byte("hello world")

	t.Run("ES256", func(t *testing.T) {
		priv, pub, err := ecdsa.GenerateKey(elliptic.P256(), crypto.SHA256)
		if err != nil {
			t.Fatalf("ecdsa.GenerateKey: %v", err)
		}
		sig1, err := Sign(AlgorithmES256, priv, msg)
		if err != nil {
			t.Fatalf("Sign1: %v", err)
		}
		sig2, err := Sign(AlgorithmES256, priv, msg)
		if err != nil {
			t.Fatalf("Sign2: %v", err)
		}
		if bytes.Equal(sig1, sig2) {
			t.Error("ES256 signatures should differ (randomized nonces)")
		}
		valid1, err := Verify(AlgorithmES256, pub, sig1, msg)
		if err != nil || !valid1 {
			t.Error("sig1 not verified")
		}
		valid2, err := Verify(AlgorithmES256, pub, sig2, msg)
		if err != nil || !valid2 {
			t.Error("sig2 not verified")
		}
	})

	t.Run("PS256", func(t *testing.T) {
		priv, pub, err := rsa.GeneratePSSKey(2048, crypto.SHA256)
		if err != nil {
			t.Fatalf("rsa.GeneratePSSKey: %v", err)
		}
		sig1, err := Sign(AlgorithmPS256, priv, msg)
		if err != nil {
			t.Fatalf("Sign1: %v", err)
		}
		sig2, err := Sign(AlgorithmPS256, priv, msg)
		if err != nil {
			t.Fatalf("Sign2: %v", err)
		}
		if bytes.Equal(sig1, sig2) {
			t.Error("PS256 signatures should differ (randomized salt)")
		}
		valid1, err := Verify(AlgorithmPS256, pub, sig1, msg)
		if err != nil || !valid1 {
			t.Error("sig1 not verified")
		}
		valid2, err := Verify(AlgorithmPS256, pub, sig2, msg)
		if err != nil || !valid2 {
			t.Error("sig2 not verified")
		}
	})
}
