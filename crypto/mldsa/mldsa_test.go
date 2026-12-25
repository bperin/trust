package mldsa_test

import (
	"bytes"
	"encoding/asn1"
	"errors"
	"testing"

	"github.com/bperin/trust/crypto/mldsa"
	"github.com/cloudflare/circl/sign/mldsa/mldsa44"
	"github.com/cloudflare/circl/sign/mldsa/mldsa65"
	"github.com/cloudflare/circl/sign/mldsa/mldsa87"
)

// keySet describes one ML-DSA parameter set for table-driven tests.
type keySet struct {
	name       string
	params     mldsa.ParameterSet
	publicSize int
	sigSize    int
	generate   func() (*mldsa.PrivateKey, *mldsa.PublicKey, error)
	newPrivate func([]byte) (*mldsa.PrivateKey, error)
	newPublic  func([]byte) (*mldsa.PublicKey, error)
	oid        asn1.ObjectIdentifier
}

// allSets returns every ML-DSA parameter set with its FIPS 204 sizes and RFC 9881 OID.
func allSets() []keySet {
	return []keySet{
		{
			name:       "ML-DSA-44",
			params:     mldsa.ParameterSet44,
			publicSize: 1312,
			sigSize:    2420,
			generate:   mldsa.GenerateKey44,
			newPrivate: mldsa.NewPrivateKey44,
			newPublic:  mldsa.NewPublicKey44,
			oid:        asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 3, 17},
		},
		{
			name:       "ML-DSA-65",
			params:     mldsa.ParameterSet65,
			publicSize: 1952,
			sigSize:    3309,
			generate:   mldsa.GenerateKey65,
			newPrivate: mldsa.NewPrivateKey65,
			newPublic:  mldsa.NewPublicKey65,
			oid:        asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 3, 18},
		},
		{
			name:       "ML-DSA-87",
			params:     mldsa.ParameterSet87,
			publicSize: 2592,
			sigSize:    4627,
			generate:   mldsa.GenerateKey87,
			newPrivate: mldsa.NewPrivateKey87,
			newPublic:  mldsa.NewPublicKey87,
			oid:        asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 3, 19},
		},
	}
}

// circlSign signs directly with circl, deterministic or randomized, using an empty context.
func circlSign(t *testing.T, params mldsa.ParameterSet, seed, msg []byte, randomized bool) []byte {
	t.Helper()
	var s [mldsa.SeedSize]byte
	copy(s[:], seed)
	switch params {
	case mldsa.ParameterSet44:
		_, priv := mldsa44.NewKeyFromSeed(&s)
		sig := make([]byte, mldsa44.SignatureSize)
		if err := mldsa44.SignTo(priv, msg, nil, randomized, sig); err != nil {
			t.Fatalf("mldsa44.SignTo: %v", err)
		}
		return sig
	case mldsa.ParameterSet65:
		_, priv := mldsa65.NewKeyFromSeed(&s)
		sig := make([]byte, mldsa65.SignatureSize)
		if err := mldsa65.SignTo(priv, msg, nil, randomized, sig); err != nil {
			t.Fatalf("mldsa65.SignTo: %v", err)
		}
		return sig
	case mldsa.ParameterSet87:
		_, priv := mldsa87.NewKeyFromSeed(&s)
		sig := make([]byte, mldsa87.SignatureSize)
		if err := mldsa87.SignTo(priv, msg, nil, randomized, sig); err != nil {
			t.Fatalf("mldsa87.SignTo: %v", err)
		}
		return sig
	default:
		t.Fatalf("unexpected parameter set %d", params)
		return nil
	}
}

// flipByte returns a copy of b with bit 0 of byte i toggled.
func flipByte(b []byte, i int) []byte {
	out := append([]byte(nil), b...)
	out[i] ^= 0x01
	return out
}

// TestGenerateKey_RoundTrip checks key sizes, parameter binding, and sign/verify round trips.
func TestGenerateKey_RoundTrip(t *testing.T) {
	t.Parallel()
	msg := []byte("ml-dsa round trip")
	for _, set := range allSets() {
		set := set
		t.Run(set.name, func(t *testing.T) {
			t.Parallel()
			priv, pub, err := set.generate()
			if err != nil {
				t.Fatalf("generate: %v", err)
			}
			if got := priv.ParameterSet(); got != set.params {
				t.Errorf("PrivateKey.ParameterSet() = %d, want %d", got, set.params)
			}
			if got := pub.ParameterSet(); got != set.params {
				t.Errorf("PublicKey.ParameterSet() = %d, want %d", got, set.params)
			}
			if !priv.Public().Equal(pub) {
				t.Error("Public() does not match the generated public key")
			}
			if got := len(pub.Bytes()); got != set.publicSize {
				t.Errorf("len(pub.Bytes()) = %d, want %d", got, set.publicSize)
			}
			if got := len(priv.Bytes()); got != mldsa.SeedSize {
				t.Errorf("len(priv.Bytes()) = %d, want %d", got, mldsa.SeedSize)
			}
			sig := priv.Sign(msg)
			if len(sig) != set.sigSize {
				t.Fatalf("len(Sign) = %d, want %d", len(sig), set.sigSize)
			}
			if !pub.Verify(sig, msg) {
				t.Error("Verify rejected a freshly signed message")
			}
		})
	}
}

// TestBytes_CopiesKeyMaterial checks Bytes returns copies that do not alias internal state.
func TestBytes_CopiesKeyMaterial(t *testing.T) {
	t.Parallel()
	for _, set := range allSets() {
		set := set
		t.Run(set.name, func(t *testing.T) {
			t.Parallel()
			priv, pub, err := set.generate()
			if err != nil {
				t.Fatalf("generate: %v", err)
			}
			seed := priv.Bytes()
			seedCopy := append([]byte(nil), seed...)
			seed[0] ^= 0xFF
			if !bytes.Equal(priv.Bytes(), seedCopy) {
				t.Error("PrivateKey.Bytes aliases the internal seed")
			}
			raw := pub.Bytes()
			rawCopy := append([]byte(nil), raw...)
			raw[0] ^= 0xFF
			if !bytes.Equal(pub.Bytes(), rawCopy) {
				t.Error("PublicKey.Bytes aliases the internal public key")
			}
		})
	}
}

// TestNewPrivateKey_SeedDeterminism proves the same seed reproduces the same key pair and signature.
func TestNewPrivateKey_SeedDeterminism(t *testing.T) {
	t.Parallel()
	for _, set := range allSets() {
		set := set
		t.Run(set.name, func(t *testing.T) {
			t.Parallel()
			priv, pub, err := set.generate()
			if err != nil {
				t.Fatalf("generate: %v", err)
			}
			assertSeedDeterminism(t, set, priv, pub)
		})
	}
}

// assertSeedDeterminism checks a seed restores the key pair, signature, and copy semantics.
func assertSeedDeterminism(t *testing.T, set keySet, priv *mldsa.PrivateKey, pub *mldsa.PublicKey) {
	t.Helper()
	seed := priv.Bytes()
	original := append([]byte(nil), seed...)
	restored, err := set.newPrivate(seed)
	if err != nil {
		t.Fatalf("NewPrivateKey: %v", err)
	}
	if !restored.Public().Equal(pub) {
		t.Error("NewPrivateKey(seed).Public() does not match the generated public key")
	}
	if !bytes.Equal(restored.Public().Bytes(), pub.Bytes()) {
		t.Error("NewPrivateKey(seed).Public().Bytes() differs from the generated public key")
	}
	if !bytes.Equal(restored.Sign([]byte("seed determinism")), priv.Sign([]byte("seed determinism"))) {
		t.Error("NewPrivateKey(seed) produced a different signature")
	}
	seed[0] ^= 0xFF
	if !bytes.Equal(priv.Bytes(), original) {
		t.Error("mutating the seed returned by Bytes altered the private key")
	}
	if !restored.Public().Equal(pub) {
		t.Error("NewPrivateKey aliases the caller's seed")
	}
	changed, err := set.newPrivate(seed)
	if err != nil {
		t.Fatalf("NewPrivateKey(changed seed): %v", err)
	}
	if changed.Public().Equal(pub) {
		t.Error("a different seed reproduced the same public key")
	}
}

// TestNewPrivateKey_InvalidLength rejects non-32-byte seeds with ErrInvalidKey.
func TestNewPrivateKey_InvalidLength(t *testing.T) {
	t.Parallel()
	for _, set := range allSets() {
		set := set
		t.Run(set.name, func(t *testing.T) {
			t.Parallel()
			for _, seed := range [][]byte{nil, {}, make([]byte, mldsa.SeedSize-1), make([]byte, mldsa.SeedSize+1), make([]byte, 64)} {
				key, err := set.newPrivate(seed)
				if key != nil {
					t.Errorf("NewPrivateKey(%d bytes) = %v, want nil key", len(seed), key)
				}
				if !errors.Is(err, mldsa.ErrInvalidKey) {
					t.Errorf("NewPrivateKey(%d bytes) error = %v, want ErrInvalidKey", len(seed), err)
				}
			}
		})
	}
}

// TestNewPublicKey_RoundTrip parses the exported public key and verifies with it.
func TestNewPublicKey_RoundTrip(t *testing.T) {
	t.Parallel()
	msg := []byte("public key round trip")
	for _, set := range allSets() {
		set := set
		t.Run(set.name, func(t *testing.T) {
			t.Parallel()
			priv, pub, err := set.generate()
			if err != nil {
				t.Fatalf("generate: %v", err)
			}
			parsed, err := set.newPublic(pub.Bytes())
			if err != nil {
				t.Fatalf("NewPublicKey: %v", err)
			}
			if parsed.ParameterSet() != set.params {
				t.Errorf("parsed ParameterSet() = %d, want %d", parsed.ParameterSet(), set.params)
			}
			if !parsed.Equal(pub) {
				t.Error("parsed public key does not equal the generated public key")
			}
			sig := priv.Sign(msg)
			if !parsed.Verify(sig, msg) {
				t.Error("parsed public key rejected a valid signature")
			}
			if parsed.Verify(flipByte(sig, 0), msg) {
				t.Error("parsed public key accepted a tampered signature")
			}
			if parsed.Verify(sig, flipByte(msg, 0)) {
				t.Error("parsed public key accepted a tampered message")
			}
		})
	}
}

// TestNewPublicKey_InvalidLength rejects wrong-length encodings with ErrInvalidKey.
func TestNewPublicKey_InvalidLength(t *testing.T) {
	t.Parallel()
	for _, set := range allSets() {
		set := set
		t.Run(set.name, func(t *testing.T) {
			t.Parallel()
			_, pub, err := set.generate()
			if err != nil {
				t.Fatalf("generate: %v", err)
			}
			raw := pub.Bytes()
			cases := [][]byte{nil, {}, raw[:len(raw)-1], append(append([]byte(nil), raw...), 0)}
			for _, other := range allSets() {
				if other.name == set.name {
					continue
				}
				_, otherPub, err := other.generate()
				if err != nil {
					t.Fatalf("generate %s: %v", other.name, err)
				}
				cases = append(cases, otherPub.Bytes())
			}
			for _, encoded := range cases {
				key, err := set.newPublic(encoded)
				if key != nil {
					t.Errorf("NewPublicKey(%d bytes) = %v, want nil key", len(encoded), key)
				}
				if !errors.Is(err, mldsa.ErrInvalidKey) {
					t.Errorf("NewPublicKey(%d bytes) error = %v, want ErrInvalidKey", len(encoded), err)
				}
			}
		})
	}
}

// TestSign_DeterministicVsRandomized proves Sign is deterministic and matches circl's deterministic path.
func TestSign_DeterministicVsRandomized(t *testing.T) {
	t.Parallel()
	msg := []byte("deterministic vs randomized")
	for _, set := range allSets() {
		set := set
		t.Run(set.name, func(t *testing.T) {
			t.Parallel()
			priv, pub, err := set.generate()
			if err != nil {
				t.Fatalf("generate: %v", err)
			}
			first := priv.Sign(msg)
			second := priv.Sign(msg)
			if !bytes.Equal(first, second) {
				t.Fatal("Sign is not deterministic")
			}
			seed := priv.Bytes()
			if want := circlSign(t, set.params, seed, msg, false); !bytes.Equal(first, want) {
				t.Error("Sign does not match circl's deterministic signature with an empty context")
			}
			randomized := circlSign(t, set.params, seed, msg, true)
			if bytes.Equal(randomized, first) {
				t.Error("circl's randomized signature equals the deterministic signature")
			}
			if !pub.Verify(randomized, msg) {
				t.Error("Verify rejected circl's randomized signature")
			}
		})
	}
}

// TestSignVerify_EmptyMessage checks the empty-message boundary signs and verifies.
func TestSignVerify_EmptyMessage(t *testing.T) {
	t.Parallel()
	for _, set := range allSets() {
		set := set
		t.Run(set.name, func(t *testing.T) {
			t.Parallel()
			priv, pub, err := set.generate()
			if err != nil {
				t.Fatalf("generate: %v", err)
			}
			for _, msg := range [][]byte{nil, {}} {
				sig := priv.Sign(msg)
				if len(sig) != set.sigSize {
					t.Fatalf("len(Sign(empty)) = %d, want %d", len(sig), set.sigSize)
				}
				if !pub.Verify(sig, msg) {
					t.Error("Verify rejected a signature over an empty message")
				}
			}
		})
	}
}

// TestVerify_TamperRejection rejects tampered signatures, messages, keys, and encodings of the wrong size.
func TestVerify_TamperRejection(t *testing.T) {
	t.Parallel()
	msg := []byte("tamper rejection")
	for _, set := range allSets() {
		set := set
		t.Run(set.name, func(t *testing.T) {
			t.Parallel()
			priv, pub, err := set.generate()
			if err != nil {
				t.Fatalf("generate: %v", err)
			}
			_, otherPub, err := set.generate()
			if err != nil {
				t.Fatalf("generate second key: %v", err)
			}
			sig := priv.Sign(msg)
			cases := []struct {
				name string
				sig  []byte
				msg  []byte
				pub  *mldsa.PublicKey
			}{
				{"tampered_signature_first_byte", flipByte(sig, 0), msg, pub},
				{"tampered_signature_middle_byte", flipByte(sig, len(sig)/2), msg, pub},
				{"tampered_signature_last_byte", flipByte(sig, len(sig)-1), msg, pub},
				{"tampered_message", sig, flipByte(msg, 0), pub},
				{"empty_signature", nil, msg, pub},
				{"truncated_signature", sig[:len(sig)-1], msg, pub},
				{"extended_signature", append(append([]byte(nil), sig...), 0), msg, pub},
				{"all_zero_signature", make([]byte, len(sig)), msg, pub},
				{"wrong_public_key", sig, msg, otherPub},
			}
			for _, tc := range cases {
				if tc.pub.Verify(tc.sig, tc.msg) {
					t.Errorf("%s: Verify returned true, want false", tc.name)
				}
			}
			for _, other := range allSets() {
				if other.name == set.name {
					continue
				}
				_, crossPub, err := other.generate()
				if err != nil {
					t.Fatalf("generate %s: %v", other.name, err)
				}
				if crossPub.Verify(sig, msg) {
					t.Errorf("%s public key verified a %s signature", other.name, set.name)
				}
			}
		})
	}
}
