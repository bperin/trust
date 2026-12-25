package mldsa_test

import (
	"crypto/sha256"
	"encoding"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
	"strings"
	"testing"

	"github.com/bperin/trust/crypto/mldsa"
)

// TestRedact_NoKeyLeak checks Redact fingerprints are short, deterministic, and expose no key bytes.
func TestRedact_NoKeyLeak(t *testing.T) {
	t.Parallel()
	for _, set := range allSets() {
		set := set
		t.Run(set.name, func(t *testing.T) {
			t.Parallel()
			priv, pub, err := set.generate()
			if err != nil {
				t.Fatalf("generate: %v", err)
			}
			assertRedactSafe(t, "private", priv.Redact(), priv.Bytes())
			assertRedactSafe(t, "public", pub.Redact(), pub.Bytes())
			if priv.Redact() != priv.Redact() {
				t.Error("private Redact() is not deterministic")
			}
			if pub.Redact() != pub.Redact() {
				t.Error("public Redact() is not deterministic")
			}
			seedSum := sha256.Sum256(priv.Bytes())
			if want := hex.EncodeToString(seedSum[:4]) + "..."; priv.Redact() != want {
				t.Errorf("private Redact() = %q, want %q", priv.Redact(), want)
			}
		})
	}
}

// assertRedactSafe checks a Redact fingerprint is 11 chars and contains no 4-byte chunk of raw.
func assertRedactSafe(t *testing.T, name, redacted string, raw []byte) {
	t.Helper()
	if !strings.HasSuffix(redacted, "...") {
		t.Errorf("%s Redact() = %q, want suffix '...'", name, redacted)
	}
	if len(redacted) != 11 {
		t.Errorf("%s Redact() length = %d, want 11", name, len(redacted))
	}
	if strings.Contains(redacted, hex.EncodeToString(raw)) {
		t.Errorf("%s Redact() exposes the full key", name)
	}
	for i := 0; i+4 <= len(raw); i++ {
		if chunk := hex.EncodeToString(raw[i : i+4]); strings.Contains(redacted, chunk) {
			t.Fatalf("%s Redact() exposes key bytes at offset %d: %q", name, i, chunk)
		}
	}
}

// TestNoKeyMaterialFormatting checks the wrappers expose no String/Format/Text/JSON marshaling of keys.
func TestNoKeyMaterialFormatting(t *testing.T) {
	t.Parallel()
	priv, pub, err := mldsa.GenerateKey44()
	if err != nil {
		t.Fatalf("generate: %v", err)
	}
	for name, value := range map[string]any{"private": priv, "public": pub} {
		if _, ok := value.(fmt.Stringer); ok {
			t.Errorf("%s implements fmt.Stringer", name)
		}
		if _, ok := value.(fmt.Formatter); ok {
			t.Errorf("%s implements fmt.Formatter", name)
		}
		if _, ok := value.(fmt.GoStringer); ok {
			t.Errorf("%s implements fmt.GoStringer", name)
		}
		if _, ok := value.(encoding.TextMarshaler); ok {
			t.Errorf("%s implements encoding.TextMarshaler", name)
		}
		if _, ok := value.(json.Marshaler); ok {
			t.Errorf("%s implements json.Marshaler", name)
		}
		encoded, err := json.Marshal(value)
		if err != nil {
			t.Fatalf("json.Marshal(%s): %v", name, err)
		}
		if string(encoded) != "{}" {
			t.Errorf("json.Marshal(%s) = %s, want {}", name, encoded)
		}
	}
}

// TestEqual checks constant-time equality across restored, distinct, and cross-set keys.
func TestEqual(t *testing.T) {
	t.Parallel()
	for _, set := range allSets() {
		set := set
		t.Run(set.name, func(t *testing.T) {
			t.Parallel()
			priv, pub, err := set.generate()
			if err != nil {
				t.Fatalf("generate: %v", err)
			}
			restored, err := set.newPrivate(priv.Bytes())
			if err != nil {
				t.Fatalf("NewPrivateKey: %v", err)
			}
			if !priv.Equal(restored) || !restored.Equal(priv) {
				t.Error("restored private key not equal to the original")
			}
			if !pub.Equal(restored.Public()) {
				t.Error("restored public key not equal to the original")
			}
			otherPriv, otherPub, err := set.generate()
			if err != nil {
				t.Fatalf("generate second key: %v", err)
			}
			if priv.Equal(otherPriv) {
				t.Error("distinct private keys reported equal")
			}
			if pub.Equal(otherPub) {
				t.Error("distinct public keys reported equal")
			}
		})
	}
}

// TestEqualCrossParameterSet checks keys from different ML-DSA sets are never equal.
func TestEqualCrossParameterSet(t *testing.T) {
	t.Parallel()
	priv44, pub44, err := mldsa.GenerateKey44()
	if err != nil {
		t.Fatalf("GenerateKey44: %v", err)
	}
	priv65, pub65, err := mldsa.GenerateKey65()
	if err != nil {
		t.Fatalf("GenerateKey65: %v", err)
	}
	if priv44.Equal(priv65) {
		t.Error("ML-DSA-44 and ML-DSA-65 private keys reported equal")
	}
	if pub44.Equal(pub65) {
		t.Error("ML-DSA-44 and ML-DSA-65 public keys reported equal")
	}
}

// TestNilAndZeroKeys checks every wrapper method is nil-safe and fails closed on zero keys.
func TestNilAndZeroKeys(t *testing.T) {
	t.Parallel()
	for name, priv := range map[string]*mldsa.PrivateKey{"nil": nil, "zero": new(mldsa.PrivateKey)} {
		assertNilSafePrivate(t, name, priv)
	}
	for name, pub := range map[string]*mldsa.PublicKey{"nil": nil, "zero": new(mldsa.PublicKey)} {
		assertNilSafePublic(t, name, pub)
	}
}

// assertNilSafePrivate checks a nil or zero PrivateKey fails closed without panicking.
func assertNilSafePrivate(t *testing.T, name string, priv *mldsa.PrivateKey) {
	t.Helper()
	if priv.ParameterSet() != 0 {
		t.Errorf("%s private ParameterSet() != 0", name)
	}
	if priv.Public() != nil {
		t.Errorf("%s private Public() != nil", name)
	}
	if priv.Bytes() != nil {
		t.Errorf("%s private Bytes() != nil", name)
	}
	if priv.Sign([]byte("msg")) != nil {
		t.Errorf("%s private Sign() != nil", name)
	}
	if priv.Redact() != "" {
		t.Errorf("%s private Redact() != empty", name)
	}
	if priv.Equal(priv) {
		t.Errorf("%s private Equal(self) = true", name)
	}
}

// assertNilSafePublic checks a nil or zero PublicKey fails closed without panicking.
func assertNilSafePublic(t *testing.T, name string, pub *mldsa.PublicKey) {
	t.Helper()
	if pub.ParameterSet() != 0 {
		t.Errorf("%s public ParameterSet() != 0", name)
	}
	if pub.Bytes() != nil {
		t.Errorf("%s public Bytes() != nil", name)
	}
	if pub.Verify(make([]byte, 2420), []byte("msg")) {
		t.Errorf("%s public Verify() = true, want false", name)
	}
	if pub.Redact() != "" {
		t.Errorf("%s public Redact() != empty", name)
	}
	if pub.Equal(pub) {
		t.Errorf("%s public Equal(self) = true", name)
	}
}

// TestParameterSet_OID checks each parameter set reports its RFC 9881 object identifier.
func TestParameterSet_OID(t *testing.T) {
	t.Parallel()
	for _, set := range allSets() {
		if got := set.params.OID(); !reflect.DeepEqual(got, set.oid) {
			t.Errorf("%s OID() = %v, want %v", set.name, got, set.oid)
		}
	}
	for _, unknown := range []mldsa.ParameterSet{0, 1, 45, 99} {
		if got := unknown.OID(); got != nil {
			t.Errorf("ParameterSet(%d).OID() = %v, want nil", int(unknown), got)
		}
	}
}

// TestParameterSet_NewKeys checks key construction by parameter set matches the typed constructors.
func TestParameterSet_NewKeys(t *testing.T) {
	t.Parallel()
	for i, set := range allSets() {
		seed := make([]byte, mldsa.SeedSize)
		seed[0] = byte(i + 1)
		priv, err := set.params.NewPrivateKey(seed)
		if err != nil {
			t.Fatalf("%s NewPrivateKey: %v", set.name, err)
		}
		wantPriv, err := set.newPrivate(seed)
		if err != nil {
			t.Fatalf("%s newPrivate: %v", set.name, err)
		}
		if !priv.Equal(wantPriv) {
			t.Errorf("%s NewPrivateKey: got != want", set.name)
		}
		if got, want := priv.ParameterSet(), set.params; got != want {
			t.Errorf("%s NewPrivateKey ParameterSet: got %v, want %v", set.name, got, want)
		}
		pub, err := set.params.NewPublicKey(priv.Public().Bytes())
		if err != nil {
			t.Fatalf("%s NewPublicKey: %v", set.name, err)
		}
		if got, want := pub.Bytes(), priv.Public().Bytes(); !pub.Equal(priv.Public()) {
			t.Errorf("%s NewPublicKey: got %x, want %x", set.name, got, want)
		}
		if got, want := pub.ParameterSet(), set.params; got != want {
			t.Errorf("%s NewPublicKey ParameterSet: got %v, want %v", set.name, got, want)
		}
		if _, err := set.params.NewPublicKey(priv.Public().Bytes()[:set.publicSize-1]); !errors.Is(err, mldsa.ErrInvalidKey) {
			t.Errorf("%s NewPublicKey short: got %v, want errors.Is ErrInvalidKey", set.name, err)
		}
		if _, err := set.params.NewPrivateKey(seed[:mldsa.SeedSize-1]); !errors.Is(err, mldsa.ErrInvalidKey) {
			t.Errorf("%s NewPrivateKey short: got %v, want errors.Is ErrInvalidKey", set.name, err)
		}
	}
	for _, unknown := range []mldsa.ParameterSet{0, 1, 45, 99} {
		if _, err := unknown.NewPublicKey(make([]byte, 1312)); !errors.Is(err, mldsa.ErrInvalidKey) {
			t.Errorf("ParameterSet(%d).NewPublicKey: got %v, want errors.Is ErrInvalidKey", int(unknown), err)
		}
		if _, err := unknown.NewPrivateKey(make([]byte, mldsa.SeedSize)); !errors.Is(err, mldsa.ErrInvalidKey) {
			t.Errorf("ParameterSet(%d).NewPrivateKey: got %v, want errors.Is ErrInvalidKey", int(unknown), err)
		}
	}
}
