package mldsa_test

import (
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"strings"
	"testing"

	"github.com/bperin/trust/crypto/mldsa"
)

func TestRoundTrip(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		params mldsa.Parameters
		size   int
	}{
		{mldsa.MLDSA44, 2420},
		{mldsa.MLDSA65, 3309},
		{mldsa.MLDSA87, 4627},
	} {
		t.Run(string(tc.params), func(t *testing.T) {
			priv, pub, err := mldsa.GenerateKey(tc.params)
			if err != nil {
				t.Fatal(err)
			}
			restored, err := mldsa.NewPrivateKey(tc.params, priv.Bytes())
			if err != nil {
				t.Fatal(err)
			}
			peer, err := mldsa.NewPublicKey(tc.params, pub.Bytes())
			if err != nil {
				t.Fatal(err)
			}
			testSignatures(t, restored, peer, tc.size)
		})
	}
}

func testSignatures(t *testing.T, priv *mldsa.PrivateKey, pub *mldsa.PublicKey, size int) {
	t.Helper()
	message, context := []byte("attestation"), strings.Repeat("a", 255)
	first, err := priv.Sign(message, context)
	if err != nil || len(first) != size {
		t.Fatalf("Sign returned length %d, error %v, want %d, nil", len(first), err, size)
	}
	next, err := priv.Sign(message, context)
	if err != nil || !pub.Verify(next, message, context) || subtle.ConstantTimeCompare(first, next) == 1 {
		t.Fatalf("second Sign failed randomized round trip, error %v", err)
	}
	for _, tc := range []struct {
		name      string
		signature []byte
		message   []byte
		context   string
		valid     bool
	}{
		{"valid", first, message, context, true},
		{"wrong context", first, message, "other", false},
		{"wrong message", first, nil, context, false},
		{"empty signature", nil, message, context, false},
		{"trailing byte", append(first, 0), message, context, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := pub.Verify(tc.signature, tc.message, tc.context); got != tc.valid {
				t.Errorf("Verify = %t, want %t", got, tc.valid)
			}
		})
	}
	if _, err := priv.Sign(message, context+"a"); !errors.Is(err, mldsa.ErrInvalidContext) {
		t.Errorf("oversized context: got %v, want ErrInvalidContext", err)
	}
}

func TestInvalidKeys(t *testing.T) {
	t.Parallel()
	var nilPrivate *mldsa.PrivateKey
	for _, tc := range []struct {
		name string
		call func() error
		want error
	}{
		{"unknown parameters", func() error { _, _, err := mldsa.GenerateKey(""); return err }, mldsa.ErrInvalidParameters},
		{"nil seed", func() error { _, err := mldsa.NewPrivateKey(mldsa.MLDSA87, nil); return err }, mldsa.ErrInvalidKey},
		{"nil private key", func() error { _, err := nilPrivate.Sign(nil, ""); return err }, mldsa.ErrInvalidKey},
		{"zero private key", func() error { _, err := new(mldsa.PrivateKey).Sign(nil, ""); return err }, mldsa.ErrInvalidKey},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if err := tc.call(); !errors.Is(err, tc.want) {
				t.Errorf("got %v, want %v", err, tc.want)
			}
		})
	}
}

func TestACVPKeyGeneration(t *testing.T) {
	t.Parallel()
	// Vectors: NIST ACVP [FIPS 204] keyGen.
	type vector struct {
		Params       mldsa.Parameters
		ID           int
		Seed, Public []byte
	}
	for _, v := range readVectors[vector](t, "acvp_keygen") {
		t.Run(fmt.Sprintf("%s/%d", v.Params, v.ID), func(t *testing.T) {
			priv, err := mldsa.NewPrivateKey(v.Params, v.Seed)
			if err != nil {
				t.Fatal(err)
			}
			if subtle.ConstantTimeCompare(priv.Public().Bytes(), v.Public) != 1 {
				t.Error("derived public key differs from the ACVP reference")
			}
		})
	}
}

func TestVerificationVectors(t *testing.T) {
	t.Parallel()
	// Vectors: NIST ACVP [FIPS 204] pure external sigVer and C2SP Wycheproof.
	type vector struct {
		Params                              mldsa.Parameters
		ID                                  int
		Public, Message, Context, Signature []byte
		Note, Result                        string
	}
	for _, file := range []string{"acvp_verify", "wycheproof_verify"} {
		for _, v := range readVectors[vector](t, file) {
			t.Run(fmt.Sprintf("%s/%s/%d/%s", file, v.Params, v.ID, v.Note), func(t *testing.T) {
				pub, err := mldsa.NewPublicKey(v.Params, v.Public)
				if err != nil && !errors.Is(err, mldsa.ErrInvalidKey) {
					t.Fatal(err)
				}
				got := err == nil && pub.Verify(v.Signature, v.Message, string(v.Context))
				if want := v.Result == "valid"; got != want {
					t.Errorf("verification = %t, want %t", got, want)
				}
			})
		}
	}
}

func readVectors[T any](t *testing.T, name string) []T {
	t.Helper()
	b, err := os.ReadFile("testdata/" + name + ".json")
	if err != nil {
		t.Fatal(err)
	}
	var vectors []T
	if err := json.Unmarshal(b, &vectors); err != nil {
		t.Fatal(err)
	}
	if len(vectors) == 0 {
		t.Fatalf("%s: no vectors", name)
	}
	return vectors
}
