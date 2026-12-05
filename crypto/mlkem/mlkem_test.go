package mlkem_test

import (
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"testing"

	"github.com/bperin/trust/crypto/mlkem"
)

func TestRoundTrip(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		params         mlkem.Parameters
		ciphertextSize int
	}{
		{mlkem.MLKEM512, 768},
		{mlkem.MLKEM768, 1088},
		{mlkem.MLKEM1024, 1568},
	} {
		t.Run(string(tc.params), func(t *testing.T) {
			priv, pub, err := mlkem.GenerateKey(tc.params)
			if err != nil {
				t.Fatal(err)
			}
			restored := restorePrivateKey(t, tc.params, priv)
			peer, err := mlkem.NewPublicKey(tc.params, pub.Bytes())
			if err != nil {
				t.Fatal(err)
			}
			ct, want, err := peer.Encapsulate()
			if err != nil || len(ct) != tc.ciphertextSize || len(want) != 32 {
				t.Fatalf("Encapsulate returned lengths (%d, %d), error %v, want (%d, 32), nil", len(ct), len(want), err, tc.ciphertextSize)
			}
			checkDecapsulation(t, restored, ct, want)
			if _, err := restored.Decapsulate(append(ct, 0)); !errors.Is(err, mlkem.ErrInvalidCiphertext) {
				t.Errorf("oversized ciphertext: got %v, want ErrInvalidCiphertext", err)
			}
		})
	}
}

func restorePrivateKey(t *testing.T, params mlkem.Parameters, priv *mlkem.PrivateKey) *mlkem.PrivateKey {
	t.Helper()
	seed := priv.Bytes()
	restored, err := mlkem.NewPrivateKey(params, seed)
	if err != nil {
		t.Fatal(err)
	}
	seed[0] ^= 1
	if subtle.ConstantTimeCompare(seed, priv.Bytes()) == 1 || subtle.ConstantTimeCompare(seed, restored.Bytes()) == 1 {
		t.Fatal("private key export or import aliases the caller's seed")
	}
	return restored
}

func TestInvalidKeys(t *testing.T) {
	t.Parallel()
	var nilPrivate *mlkem.PrivateKey
	var nilPublic *mlkem.PublicKey
	for _, tc := range []struct {
		name string
		call func() error
		want error
	}{
		{"unknown parameters", func() error { _, _, err := mlkem.GenerateKey(""); return err }, mlkem.ErrInvalidParameters},
		{"nil seed", func() error { _, err := mlkem.NewPrivateKey(mlkem.MLKEM768, nil); return err }, mlkem.ErrInvalidKey},
		{"oversized seed", func() error {
			_, err := mlkem.NewPrivateKey(mlkem.MLKEM768, make([]byte, mlkem.SeedSize+1))
			return err
		}, mlkem.ErrInvalidKey},
		{"nil private key", func() error { _, err := nilPrivate.Decapsulate(nil); return err }, mlkem.ErrInvalidKey},
		{"nil public key", func() error { _, _, err := nilPublic.Encapsulate(); return err }, mlkem.ErrInvalidKey},
		{"zero private key", func() error { _, err := new(mlkem.PrivateKey).Decapsulate(nil); return err }, mlkem.ErrInvalidKey},
		{"zero public key", func() error { _, _, err := new(mlkem.PublicKey).Encapsulate(); return err }, mlkem.ErrInvalidKey},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if err := tc.call(); !errors.Is(err, tc.want) {
				t.Errorf("got %v, want %v", err, tc.want)
			}
		})
	}
}

func TestACVP(t *testing.T) {
	t.Parallel()
	// Vectors: NIST ACVP [FIPS 203] keyGen and encapsulationKeyCheck.
	type vector struct {
		Params       mlkem.Parameters
		ID           int
		Seed, Public []byte
	}
	for _, tc := range []struct {
		file  string
		check func(*testing.T, vector)
	}{
		{"acvp_keygen", func(t *testing.T, v vector) {
			priv, err := mlkem.NewPrivateKey(v.Params, v.Seed)
			if err != nil {
				t.Fatal(err)
			}
			if subtle.ConstantTimeCompare(priv.Public().Bytes(), v.Public) != 1 {
				t.Error("derived public key differs from the ACVP reference")
			}
		}},
		{"acvp_invalid_public_key", func(t *testing.T, v vector) {
			if _, err := mlkem.NewPublicKey(v.Params, v.Public); !errors.Is(err, mlkem.ErrInvalidKey) {
				t.Errorf("noncanonical encapsulation key: got %v, want ErrInvalidKey", err)
			}
		}},
	} {
		for _, v := range readVectors[vector](t, tc.file) {
			t.Run(fmt.Sprintf("%s/%s/%d", tc.file, v.Params, v.ID), func(t *testing.T) { tc.check(t, v) })
		}
	}
}

func TestWycheproofDecapsulation(t *testing.T) {
	t.Parallel()
	type vector struct {
		Params                   mlkem.Parameters
		ID                       int
		Seed, Ciphertext, Secret []byte
		Note, Result             string
	}
	for _, v := range readVectors[vector](t, "wycheproof_decaps") {
		t.Run(fmt.Sprintf("%s/%d/%s", v.Params, v.ID, v.Note), func(t *testing.T) {
			priv, err := mlkem.NewPrivateKey(v.Params, v.Seed)
			if v.Result == "invalid" {
				checkMalformedInput(t, priv, err, v.Ciphertext)
				return
			}
			if v.Result != "valid" || err != nil {
				t.Fatalf("vector result %q with key import error %v, want valid key", v.Result, err)
			}
			checkDecapsulation(t, priv, v.Ciphertext, v.Secret)
		})
	}
}

func checkMalformedInput(t *testing.T, priv *mlkem.PrivateKey, err error, ciphertext []byte) {
	t.Helper()
	if errors.Is(err, mlkem.ErrInvalidKey) {
		return
	}
	if err != nil {
		t.Fatal(err)
	}
	if _, err := priv.Decapsulate(ciphertext); !errors.Is(err, mlkem.ErrInvalidCiphertext) {
		t.Errorf("invalid ciphertext: got %v, want ErrInvalidCiphertext", err)
	}
}

func checkDecapsulation(t *testing.T, priv *mlkem.PrivateKey, ct, want []byte) {
	t.Helper()
	got, err := priv.Decapsulate(ct)
	if err != nil || subtle.ConstantTimeCompare(got, want) != 1 {
		t.Fatalf("decapsulation did not yield the expected secret, error %v", err)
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
