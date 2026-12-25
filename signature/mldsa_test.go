package signature

import (
	"bytes"
	"context"
	"errors"
	"reflect"
	"testing"

	"github.com/bperin/trust/crypto/ed25519"
	"github.com/bperin/trust/crypto/mldsa"
)

// mldsaCase pairs an ML-DSA algorithm with its parameter set and signature size.
type mldsaCase struct {
	name   string
	alg    Algorithm
	params mldsa.ParameterSet
	sigLen int
}

// mldsaCases lists every registered ML-DSA algorithm.
func mldsaCases() []mldsaCase {
	return []mldsaCase{
		{"ML-DSA-44", AlgorithmMLDSA44, mldsa.ParameterSet44, 2420},
		{"ML-DSA-65", AlgorithmMLDSA65, mldsa.ParameterSet65, 3309},
		{"ML-DSA-87", AlgorithmMLDSA87, mldsa.ParameterSet87, 4627},
	}
}

// TestMLDSAAlgorithmForKeys checks each ML-DSA parameter set binds to its canonical Algorithm and CanSign is true.
func TestMLDSAAlgorithmForKeys(t *testing.T) {
	t.Parallel()
	for _, tc := range mldsaCases() {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			assertMLDSAAlgorithmForKeys(t, tc)
		})
	}
}

// assertMLDSAAlgorithmForKeys checks key parameter sets, algorithm resolution, and CanSign for one set.
func assertMLDSAAlgorithmForKeys(t *testing.T, tc mldsaCase) {
	t.Helper()
	kp := generateKeyPair(t, tc.alg)
	priv, ok := kp.priv.(*mldsa.PrivateKey)
	if !ok {
		t.Fatalf("generated private key = %T, want *mldsa.PrivateKey", kp.priv)
	}
	pub, ok := kp.pub.(*mldsa.PublicKey)
	if !ok {
		t.Fatalf("generated public key = %T, want *mldsa.PublicKey", kp.pub)
	}
	if got := priv.ParameterSet(); got != tc.params {
		t.Errorf("private ParameterSet() = %d, want %d", got, tc.params)
	}
	if got := pub.ParameterSet(); got != tc.params {
		t.Errorf("public ParameterSet() = %d, want %d", got, tc.params)
	}
	if got, err := AlgorithmForPrivateKey(priv); err != nil || got != tc.alg {
		t.Errorf("AlgorithmForPrivateKey = (%v, %v), want (%v, nil)", got, err, tc.alg)
	}
	if got, err := AlgorithmForPublicKey(pub); err != nil || got != tc.alg {
		t.Errorf("AlgorithmForPublicKey = (%v, %v), want (%v, nil)", got, err, tc.alg)
	}
	if !CanSign(tc.alg) {
		t.Errorf("CanSign(%s) = false, want true", tc.name)
	}
}

// TestMLDSAAlgorithmMetadata pins the RFC 9964 JOSE names and COSE labels for the three ML-DSA algorithms.
func TestMLDSAAlgorithmMetadata(t *testing.T) {
	t.Parallel()
	cose := map[Algorithm]int64{AlgorithmMLDSA44: -48, AlgorithmMLDSA65: -49, AlgorithmMLDSA87: -50}
	for _, tc := range mldsaCases() {
		if got := tc.alg.JOSE(); got != tc.name {
			t.Errorf("JOSE() = %q, want %q", got, tc.name)
		}
		if got, want := tc.alg.COSE(), cose[tc.alg]; got != want {
			t.Errorf("COSE() = %d, want %d", got, want)
		}
		if got, ok := AlgorithmForJOSE(tc.name); !ok || got != tc.alg {
			t.Errorf("AlgorithmForJOSE(%q) = (%v, %v), want (%v, true)", tc.name, got, ok, tc.alg)
		}
		if got, ok := AlgorithmForCOSE(cose[tc.alg]); !ok || got != tc.alg {
			t.Errorf("AlgorithmForCOSE(%d) = (%v, %v), want (%v, true)", cose[tc.alg], got, ok, tc.alg)
		}
	}
}

// TestMLDSADispatchRoundTrip signs, verifies, and rejects tampered or malformed signatures for every ML-DSA set.
func TestMLDSADispatchRoundTrip(t *testing.T) {
	t.Parallel()
	msg := []byte("ml-dsa dispatch round trip")
	for _, tc := range mldsaCases() {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			kp := generateKeyPair(t, tc.alg)
			sig1, err := Sign(tc.alg, kp.priv, msg)
			if err != nil {
				t.Fatalf("Sign: %v", err)
			}
			if len(sig1) != tc.sigLen {
				t.Fatalf("len(Sign) = %d, want %d", len(sig1), tc.sigLen)
			}
			valid, err := Verify(tc.alg, kp.pub, sig1, msg)
			if err != nil || !valid {
				t.Fatalf("Verify = (%v, %v), want (true, nil)", valid, err)
			}
			sig2, err := Sign(tc.alg, kp.priv, msg)
			if err != nil {
				t.Fatalf("Sign second time: %v", err)
			}
			if !bytes.Equal(sig1, sig2) {
				t.Error("Sign is not deterministic for ML-DSA")
			}

			tamperedSig := append([]byte(nil), sig1...)
			tamperedSig[0] ^= 0x01
			assertRejected(t, tc.alg, kp.pub, tamperedSig, msg)
			assertRejected(t, tc.alg, kp.pub, sig1, []byte("different message"))
			assertRejected(t, tc.alg, kp.pub, nil, msg)
			assertRejected(t, tc.alg, kp.pub, sig1[:len(sig1)-1], msg)
			assertRejected(t, tc.alg, kp.pub, append(append([]byte(nil), sig1...), 0), msg)
		})
	}
}

// TestMLDSAWrongParameterSet checks a key bound to one ML-DSA set is rejected under another set's algorithm.
func TestMLDSAWrongParameterSet(t *testing.T) {
	t.Parallel()
	msg := []byte("ml-dsa parameter set binding")
	cases := mldsaCases()
	for i, tc := range cases {
		tc := tc
		other := cases[(i+1)%len(cases)]
		t.Run(tc.name+"_as_"+other.name, func(t *testing.T) {
			t.Parallel()
			kp := generateKeyPair(t, tc.alg)
			if _, err := Sign(other.alg, kp.priv, msg); !mldsaMismatch(err, other.alg, tc.alg) {
				t.Errorf("Sign(%s, %s key) error = %v, want ErrAlgMismatch{%s, %s}", other.name, tc.name, err, other.name, tc.name)
			}
			sig, err := Sign(tc.alg, kp.priv, msg)
			if err != nil {
				t.Fatalf("Sign(%s): %v", tc.name, err)
			}
			valid, err := Verify(other.alg, kp.pub, sig, msg)
			if valid {
				t.Errorf("Verify(%s, %s key) = true, want false", other.name, tc.name)
			}
			if !mldsaMismatch(err, other.alg, tc.alg) {
				t.Errorf("Verify(%s, %s key) error = %v, want ErrAlgMismatch{%s, %s}", other.name, tc.name, err, other.name, tc.name)
			}
		})
	}
}

// mldsaMismatch reports whether err is an ErrAlgMismatch with the expected and got algorithms.
func mldsaMismatch(err error, expected, got Algorithm) bool {
	var mismatch *ErrAlgMismatch
	return errors.As(err, &mismatch) && mismatch.Expected == expected && mismatch.Got == got
}

// TestMLDSAWrongKeyType checks non-ML-DSA keys are rejected structurally under ML-DSA algorithms.
func TestMLDSAWrongKeyType(t *testing.T) {
	t.Parallel()
	edPriv, edPub, err := ed25519.GenerateKey()
	if err != nil {
		t.Fatalf("ed25519.GenerateKey: %v", err)
	}
	msg := []byte("wrong key type")
	for _, tc := range mldsaCases() {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			if _, err := Sign(tc.alg, edPriv, msg); !mldsaMismatch(err, tc.alg, AlgorithmEdDSA) {
				t.Errorf("Sign(%s, Ed25519 key) error = %v, want ErrAlgMismatch{%s, EdDSA}", tc.name, err, tc.name)
			}
			valid, err := Verify(tc.alg, edPub, []byte("sig"), msg)
			if valid {
				t.Errorf("Verify(%s, Ed25519 key) = true, want false", tc.name)
			}
			if !mldsaMismatch(err, tc.alg, AlgorithmEdDSA) {
				t.Errorf("Verify(%s, Ed25519 key) error = %v, want ErrAlgMismatch{%s, EdDSA}", tc.name, err, tc.name)
			}
		})
	}
}

// TestMLDSALocalSigner checks LocalSigner dispatches ML-DSA keys, exposes *mldsa.PublicKey, and verifies.
func TestMLDSALocalSigner(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	msg := []byte("ml-dsa local signer")
	for _, tc := range mldsaCases() {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			kp := generateKeyPair(t, tc.alg)
			signer, err := NewLocalSigner(kp.priv)
			if err != nil {
				t.Fatalf("NewLocalSigner: %v", err)
			}
			if signer.alg != tc.alg {
				t.Errorf("signer.alg = %v, want %v", signer.alg, tc.alg)
			}
			pub, err := signer.PublicKey(ctx)
			if err != nil {
				t.Fatalf("PublicKey: %v", err)
			}
			if got, want := reflect.TypeOf(pub), reflect.TypeOf((*mldsa.PublicKey)(nil)); got != want {
				t.Errorf("PublicKey type = %v, want %v", got, want)
			}
			sig, err := signer.Sign(ctx, msg)
			if err != nil {
				t.Fatalf("Sign: %v", err)
			}
			if len(sig) != tc.sigLen {
				t.Errorf("len(sig) = %d, want %d", len(sig), tc.sigLen)
			}
			valid, err := Verify(tc.alg, pub, sig, msg)
			if err != nil || !valid {
				t.Errorf("Verify = (%v, %v), want (true, nil)", valid, err)
			}
		})
	}
}
