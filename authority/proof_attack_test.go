package authority

import (
	"context"
	"crypto"
	"crypto/elliptic"
	"encoding/asn1"
	"errors"
	"math/big"
	"testing"
	"time"

	"github.com/bperin/trust/crypto/ecdsa"
	"github.com/bperin/trust/crypto/ed25519"
	"github.com/bperin/trust/crypto/rsa"
	"github.com/bperin/trust/crypto/secp256k1"
	"github.com/bperin/trust/signature"
)

// attackAuthorityKey is a generated key pair for one signature algorithm.
type attackAuthorityKey struct {
	name string
	alg  signature.Algorithm
	priv crypto.PrivateKey
	pub  crypto.PublicKey
}

// attackAuthorityKeys generates one key pair for every registered algorithm.
func attackAuthorityKeys(t *testing.T) []attackAuthorityKey {
	t.Helper()
	edPriv, edPub, err := ed25519.GenerateKey()
	if err != nil {
		t.Fatalf("generate EdDSA key: got %v, want nil", err)
	}
	p256Priv, p256Pub, err := ecdsa.GenerateKey(elliptic.P256(), crypto.SHA256)
	if err != nil {
		t.Fatalf("generate ES256 key: got %v, want nil", err)
	}
	p384Priv, p384Pub, err := ecdsa.GenerateKey(elliptic.P384(), crypto.SHA384)
	if err != nil {
		t.Fatalf("generate ES384 key: got %v, want nil", err)
	}
	k1Priv, k1Pub, err := secp256k1.GenerateKey()
	if err != nil {
		t.Fatalf("generate ES256K key: got %v, want nil", err)
	}
	keys := []attackAuthorityKey{
		{name: "EdDSA", alg: signature.AlgorithmEdDSA, priv: edPriv, pub: edPub},
		{name: "ES256", alg: signature.AlgorithmES256, priv: p256Priv, pub: p256Pub},
		{name: "ES384", alg: signature.AlgorithmES384, priv: p384Priv, pub: p384Pub},
		{name: "ES256K", alg: signature.AlgorithmES256K, priv: k1Priv, pub: k1Pub},
	}
	for _, spec := range []struct {
		name string
		alg  signature.Algorithm
		hash crypto.Hash
		rsa  bool
	}{
		{name: "PS256", alg: signature.AlgorithmPS256, hash: crypto.SHA256},
		{name: "PS384", alg: signature.AlgorithmPS384, hash: crypto.SHA384},
		{name: "PS512", alg: signature.AlgorithmPS512, hash: crypto.SHA512},
		{name: "RS256", alg: signature.AlgorithmRS256, hash: crypto.SHA256, rsa: true},
		{name: "RS384", alg: signature.AlgorithmRS384, hash: crypto.SHA384, rsa: true},
		{name: "RS512", alg: signature.AlgorithmRS512, hash: crypto.SHA512, rsa: true},
	} {
		var (
			priv crypto.PrivateKey
			pub  crypto.PublicKey
		)
		if spec.rsa {
			priv, pub, err = rsa.GeneratePKCS1Key(2048, spec.hash)
		} else {
			priv, pub, err = rsa.GeneratePSSKey(2048, spec.hash)
		}
		if err != nil {
			t.Fatalf("generate %s key: got %v, want nil", spec.name, err)
		}
		keys = append(keys, attackAuthorityKey{name: spec.name, alg: spec.alg, priv: priv, pub: pub})
	}
	return keys
}

// attackAuthorityKeyByName returns the generated key for name.
func attackAuthorityKeyByName(t *testing.T, keys []attackAuthorityKey, name string) attackAuthorityKey {
	t.Helper()
	for _, k := range keys {
		if k.name == name {
			return k
		}
	}
	t.Fatalf("no key named %s", name)
	return attackAuthorityKey{}
}

// attackUnsignedAuthority returns a structurally valid unsigned authority.
func attackUnsignedAuthority() *Authority {
	now := time.Now().Truncate(time.Second).UTC()
	return &Authority{
		Subject:      "did:trust:root",
		Capabilities: []Capability{CapabilityAttest},
		Validity:     Validity{NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour)},
		Status:       StatusActive,
	}
}

// attackSignedAuthority signs a fresh authority with key.
func attackSignedAuthority(t *testing.T, key crypto.PrivateKey) *Authority {
	t.Helper()
	auth := attackUnsignedAuthority()
	if err := SignAuthority(context.Background(), auth, attackSigner(t, key), "root-key"); err != nil {
		t.Fatalf("SignAuthority: got %v, want nil", err)
	}
	return auth
}

// attackSigner wraps key in a LocalSigner, or in a test-only legacy crypto/rsa
// signer for the verify-only RS* keys, failing the test on error.
func attackSigner(t *testing.T, key crypto.PrivateKey) signature.Signer {
	t.Helper()
	if pkcs1, ok := key.(*rsa.PKCS1PrivateKey); ok {
		return &legacyRSASigner{t: t, priv: pkcs1, pub: pkcs1.Public()}
	}
	s, err := signature.NewLocalSigner(key)
	if err != nil {
		t.Fatalf("NewLocalSigner: got %v, want nil", err)
	}
	return s
}

// attackCloneAuthority returns a copy of auth whose proof signature slice is independent.
func attackCloneAuthority(auth *Authority) *Authority {
	c := *auth
	c.Capabilities = append([]Capability(nil), auth.Capabilities...)
	c.Proof.Signature = append([]byte(nil), auth.Proof.Signature...)
	return &c
}

// attackCurveOrder returns the group order and coordinate width for an ECDSA alg.
func attackCurveOrder(t *testing.T, alg signature.Algorithm) (*big.Int, int) {
	t.Helper()
	switch alg {
	case signature.AlgorithmES256:
		return elliptic.P256().Params().N, 32
	case signature.AlgorithmES384:
		return elliptic.P384().Params().N, 48
	case signature.AlgorithmES256K:
		n, _ := new(big.Int).SetString("fffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141", 16)
		return n, 32
	default:
		t.Fatalf("no curve order for %s", alg.JOSE())
		return nil, 0
	}
}

// attackHighSAuthoritySignature rewrites a proof signature to its high-s counterpart.
func attackHighSAuthoritySignature(t *testing.T, alg signature.Algorithm, sig []byte) []byte {
	t.Helper()
	n, size := attackCurveOrder(t, alg)
	half := new(big.Int).Rsh(n, 1)
	if alg == signature.AlgorithmES256K {
		if len(sig) != 2*size {
			t.Fatalf("ES256K signature length = %d, want %d", len(sig), 2*size)
		}
		out := append([]byte(nil), sig...)
		s := new(big.Int).SetBytes(out[size:])
		if s.Cmp(half) <= 0 {
			s = new(big.Int).Sub(n, s)
		}
		s.FillBytes(out[size:])
		return out
	}
	var parsed struct{ R, S *big.Int }
	if _, err := asn1.Unmarshal(sig, &parsed); err != nil {
		t.Fatalf("unmarshal DER proof signature: got %v, want nil", err)
	}
	if parsed.S.Cmp(half) <= 0 {
		parsed.S = new(big.Int).Sub(n, parsed.S)
	}
	out, err := asn1.Marshal(parsed)
	if err != nil {
		t.Fatalf("marshal high-s DER signature: got %v, want nil", err)
	}
	return out
}

// TestAttackAuthorityAlgorithmConfusion verifies every cross-algorithm proof/key pair is rejected with ErrWrongKey.
func TestAttackAuthorityAlgorithmConfusion(t *testing.T) {
	t.Parallel()
	keys := attackAuthorityKeys(t)
	for _, signer := range keys {
		signer := signer
		auth := attackSignedAuthority(t, signer.priv)
		for _, verifier := range keys {
			if verifier.name == signer.name {
				continue
			}
			verifier := verifier
			t.Run(signer.name+"_proof_with_"+verifier.name+"_key", func(t *testing.T) {
				if err := VerifyAuthorityProof(auth, verifier.pub); !errors.Is(err, ErrWrongKey) {
					t.Errorf("VerifyAuthorityProof(%s proof, %s key): got error %v, want errors.Is(_, %v)", signer.name, verifier.name, err, ErrWrongKey)
				}
			})
			t.Run(signer.name+"_proof_alg_rewritten_to_"+verifier.name, func(t *testing.T) {
				rewritten := attackCloneAuthority(auth)
				rewritten.Proof.Algorithm = verifier.alg
				if err := VerifyAuthorityProof(rewritten, verifier.pub); !errors.Is(err, ErrTamperedAuthority) {
					t.Errorf("VerifyAuthorityProof(%s proof rewritten to %s): got error %v, want errors.Is(_, %v)", signer.name, verifier.name, err, ErrTamperedAuthority)
				}
			})
		}
	}
}

// TestAttackAuthorityAlgNoneAndEmptySignature verifies unregistered algorithms and empty or tampered proofs are rejected.
func TestAttackAuthorityAlgNoneAndEmptySignature(t *testing.T) {
	t.Parallel()
	keys := attackAuthorityKeys(t)
	ed := attackAuthorityKeyByName(t, keys, "EdDSA")
	signed := attackSignedAuthority(t, ed.priv)
	validSig := append([]byte(nil), signed.Proof.Signature...)
	flippedSig := append([]byte(nil), validSig...)
	flippedSig[len(flippedSig)-1] ^= 0x01

	tests := []struct {
		name    string
		auth    *Authority
		key     crypto.PublicKey
		wantErr error
	}{
		{
			name: "proof alg unregistered zero",
			auth: func() *Authority {
				a := attackCloneAuthority(signed)
				a.Proof.Algorithm = 0
				return a
			}(),
			key:     ed.pub,
			wantErr: ErrWrongKey,
		},
		{
			name: "proof alg unregistered 999",
			auth: func() *Authority {
				a := attackCloneAuthority(signed)
				a.Proof.Algorithm = signature.Algorithm(999)
				return a
			}(),
			key:     ed.pub,
			wantErr: ErrWrongKey,
		},
		{
			name: "empty signature",
			auth: func() *Authority {
				a := attackCloneAuthority(signed)
				a.Proof.Signature = nil
				return a
			}(),
			key:     ed.pub,
			wantErr: ErrTamperedAuthority,
		},
		{
			name: "one byte signature",
			auth: func() *Authority {
				a := attackCloneAuthority(signed)
				a.Proof.Signature = []byte{0x01}
				return a
			}(),
			key:     ed.pub,
			wantErr: ErrTamperedAuthority,
		},
		{
			name: "all zero signature",
			auth: func() *Authority {
				a := attackCloneAuthority(signed)
				a.Proof.Signature = make([]byte, 64)
				return a
			}(),
			key:     ed.pub,
			wantErr: ErrTamperedAuthority,
		},
		{
			name: "flipped signature byte",
			auth: func() *Authority {
				a := attackCloneAuthority(signed)
				a.Proof.Signature = flippedSig
				return a
			}(),
			key:     ed.pub,
			wantErr: ErrTamperedAuthority,
		},
		{
			name: "alg zero with nil key",
			auth: func() *Authority {
				a := attackCloneAuthority(signed)
				a.Proof.Algorithm = 0
				return a
			}(),
			key:     nil,
			wantErr: ErrWrongKey,
		},
		{
			name:    "empty authority with valid key",
			auth:    &Authority{},
			key:     ed.pub,
			wantErr: ErrWrongKey,
		},
		{
			name: "EdDSA proof alg with ES256K key",
			auth: func() *Authority {
				a := attackCloneAuthority(signed)
				a.Proof.Algorithm = signature.AlgorithmEdDSA
				return a
			}(),
			key:     attackAuthorityKeyByName(t, keys, "ES256K").pub,
			wantErr: ErrWrongKey,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := VerifyAuthorityProof(tt.auth, tt.key)
			if got, want := errors.Is(err, tt.wantErr), true; got != want {
				t.Errorf("VerifyAuthorityProof(%s): got error %v, want errors.Is(_, %v) = %v", tt.name, err, tt.wantErr, want)
			}
		})
	}
}

// TestAttackAuthorityKeySubstitution verifies valid proofs are bound to their key, key ID, algorithm, and content.
func TestAttackAuthorityKeySubstitution(t *testing.T) {
	t.Parallel()
	keys := attackAuthorityKeys(t)
	ed := attackAuthorityKeyByName(t, keys, "EdDSA")
	otherPriv, otherPub, err := ed25519.GenerateKey()
	if err != nil {
		t.Fatalf("generate second Ed25519 key: got %v, want nil", err)
	}
	signed := attackSignedAuthority(t, ed.priv)
	otherSigned := attackSignedAuthority(t, otherPriv)
	differentContent := attackCloneAuthority(signed)
	differentContent.Subject = "did:trust:mallory"

	tests := []struct {
		name    string
		auth    *Authority
		key     crypto.PublicKey
		wantErr error
	}{
		{name: "same algorithm substituted key", auth: signed, key: otherPub, wantErr: ErrTamperedAuthority},
		{name: "signature from another authority on victim content", auth: func() *Authority {
			a := attackCloneAuthority(signed)
			a.Proof.Signature = append([]byte(nil), otherSigned.Proof.Signature...)
			return a
		}(), key: ed.pub, wantErr: ErrTamperedAuthority},
		{name: "proof key ID rewritten after signing", auth: func() *Authority {
			a := attackCloneAuthority(signed)
			a.Proof.KeyID = "other-key"
			return a
		}(), key: ed.pub, wantErr: ErrTamperedAuthority},
		{name: "subject rewritten after signing", auth: differentContent, key: ed.pub, wantErr: ErrTamperedAuthority},
		{name: "status rewritten after signing", auth: func() *Authority {
			a := attackCloneAuthority(signed)
			a.Status = StatusRevoked
			return a
		}(), key: ed.pub, wantErr: ErrTamperedAuthority},
		{name: "proof alg rewritten to attacker algorithm", auth: func() *Authority {
			a := attackCloneAuthority(signed)
			a.Proof.Algorithm = signature.AlgorithmES256K
			return a
		}(), key: attackAuthorityKeyByName(t, keys, "ES256K").pub, wantErr: ErrTamperedAuthority},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := VerifyAuthorityProof(tt.auth, tt.key)
			if got, want := errors.Is(err, tt.wantErr), true; got != want {
				t.Errorf("VerifyAuthorityProof(%s): got error %v, want errors.Is(_, %v) = %v", tt.name, err, tt.wantErr, want)
			}
		})
	}
}

// TestAttackAuthorityHighSMalleability verifies high-s ECDSA proof signatures are rejected as malleable.
func TestAttackAuthorityHighSMalleability(t *testing.T) {
	t.Parallel()
	keys := attackAuthorityKeys(t)
	algs := []signature.Algorithm{signature.AlgorithmES256, signature.AlgorithmES384, signature.AlgorithmES256K}
	for _, alg := range algs {
		alg := alg
		var key attackAuthorityKey
		for _, k := range keys {
			if k.alg == alg {
				key = k
				break
			}
		}
		signed := attackSignedAuthority(t, key.priv)
		high := attackCloneAuthority(signed)
		high.Proof.Signature = attackHighSAuthoritySignature(t, alg, signed.Proof.Signature)
		flipped := attackCloneAuthority(signed)
		flipped.Proof.Signature[len(flipped.Proof.Signature)-1] ^= 0x01

		tests := []struct {
			name string
			auth *Authority
		}{
			{name: "high_s_" + alg.JOSE(), auth: high},
			{name: "flipped_signature_" + alg.JOSE(), auth: flipped},
		}
		for _, tt := range tests {
			tt := tt
			t.Run(tt.name, func(t *testing.T) {
				err := VerifyAuthorityProof(tt.auth, key.pub)
				if got, want := errors.Is(err, ErrTamperedAuthority), true; got != want {
					t.Errorf("VerifyAuthorityProof(%s): got error %v, want errors.Is(_, %v) = %v", tt.name, err, ErrTamperedAuthority, want)
				}
			})
		}
	}
}

// TestAttackAuthorityRequiredInputs verifies nil and omitted inputs are programmer errors, never Valid.
func TestAttackAuthorityRequiredInputs(t *testing.T) {
	t.Parallel()
	keys := attackAuthorityKeys(t)
	ed := attackAuthorityKeyByName(t, keys, "EdDSA")
	signed := attackSignedAuthority(t, ed.priv)

	tests := []struct {
		name    string
		auth    *Authority
		key     crypto.PublicKey
		wantErr error
	}{
		{name: "nil authority", auth: nil, key: ed.pub, wantErr: ErrNilAuthority},
		{name: "nil authority and nil key", auth: nil, key: nil, wantErr: ErrNilAuthority},
		{name: "nil signing key", auth: signed, key: nil, wantErr: ErrWrongKey},
		{name: "zero-value authority and nil key", auth: &Authority{}, key: nil, wantErr: ErrWrongKey},
		{name: "zero-value authority with valid key", auth: &Authority{}, key: ed.pub, wantErr: ErrWrongKey},
		{name: "valid authority with nil signature", auth: func() *Authority {
			a := attackCloneAuthority(signed)
			a.Proof.Signature = nil
			return a
		}(), key: ed.pub, wantErr: ErrTamperedAuthority},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := VerifyAuthorityProof(tt.auth, tt.key)
			if got, want := errors.Is(err, tt.wantErr), true; got != want {
				t.Errorf("VerifyAuthorityProof(%s): got error %v, want errors.Is(_, %v) = %v", tt.name, err, tt.wantErr, want)
			}
		})
	}

	t.Run("SignAuthority nil authority", func(t *testing.T) {
		err := SignAuthority(context.Background(), nil, attackSigner(t, ed.priv), "root-key")
		if !errors.Is(err, ErrNilAuthority) {
			t.Errorf("SignAuthority(nil): got error %v, want errors.Is(_, %v)", err, ErrNilAuthority)
		}
	})
	t.Run("SignAuthority nil signer", func(t *testing.T) {
		err := SignAuthority(context.Background(), attackUnsignedAuthority(), nil, "root-key")
		if err == nil {
			t.Errorf("SignAuthority(nil signer): got nil error, want rejection")
		}
	})
}
