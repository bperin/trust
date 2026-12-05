package slhdsa_test

import (
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"strings"
	"testing"

	"github.com/bperin/trust/crypto/slhdsa"
)

func TestRoundTrip(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		params  slhdsa.Parameters
		foreign slhdsa.Parameters
		size    int
	}{
		{slhdsa.SHA2_128f, slhdsa.SHAKE_128f, 17088},
		{slhdsa.SHA2_256s, slhdsa.SHAKE_256s, 29792},
		{slhdsa.SHA2_256f, slhdsa.SHAKE_256f, 49856},
		{slhdsa.SHAKE_256s, slhdsa.SHA2_256s, 29792},
		{slhdsa.SHAKE_256f, slhdsa.SHA2_256f, 49856},
	} {
		t.Run(string(tc.params), func(t *testing.T) {
			t.Parallel()
			priv, pub, err := slhdsa.GenerateKey(tc.params)
			if err != nil {
				t.Fatal(err)
			}
			restored, err := slhdsa.NewPrivateKey(tc.params, priv.Bytes())
			if err != nil {
				t.Fatal(err)
			}
			encoded := pub.Bytes()
			peer, err := slhdsa.NewPublicKey(tc.params, encoded)
			if err != nil {
				t.Fatal(err)
			}
			wrongSuite, err := slhdsa.NewPublicKey(tc.foreign, encoded)
			if err != nil {
				t.Fatal(err)
			}
			testSignatures(t, restored, peer, wrongSuite, tc.size)
		})
	}
}

func testSignatures(t *testing.T, priv *slhdsa.PrivateKey, pub, wrongSuite *slhdsa.PublicKey, size int) {
	t.Helper()
	context := strings.Repeat("a", 255)
	first, err := priv.Sign(nil, context)
	if err != nil || len(first) != size {
		t.Fatalf("Sign returned length %d, error %v, want %d, nil", len(first), err, size)
	}
	next, err := priv.Sign(nil, context)
	if err != nil || !pub.Verify(next, nil, context) || subtle.ConstantTimeCompare(first, next) == 1 {
		t.Fatalf("second Sign failed randomized round trip, error %v", err)
	}
	modified := append([]byte(nil), first...)
	modified[len(modified)-1] ^= 1
	for _, tc := range []struct {
		name      string
		key       *slhdsa.PublicKey
		signature []byte
		message   []byte
		context   string
		valid     bool
	}{
		{"valid", pub, first, nil, context, true},
		{"modified signature", pub, modified, nil, context, false},
		{"wrong context", pub, first, nil, "other", false},
		{"wrong message", pub, first, []byte{0}, context, false},
		{"empty signature", pub, nil, nil, context, false},
		{"trailing byte", pub, append(first, 0), nil, context, false},
		{"wrong parameter set", wrongSuite, first, nil, context, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := tc.key.Verify(tc.signature, tc.message, tc.context); got != tc.valid {
				t.Errorf("Verify = %t, want %t", got, tc.valid)
			}
		})
	}
	if _, err := priv.Sign(nil, context+"a"); !errors.Is(err, slhdsa.ErrInvalidContext) {
		t.Errorf("oversized context: got %v, want ErrInvalidContext", err)
	}
}

func TestInvalidKeys(t *testing.T) {
	t.Parallel()
	var nilPrivate *slhdsa.PrivateKey
	for _, tc := range []struct {
		name string
		call func() error
		want error
	}{
		{"unknown parameters", func() error { _, _, err := slhdsa.GenerateKey(""); return err }, slhdsa.ErrInvalidParameters},
		{"short private key", func() error { _, err := slhdsa.NewPrivateKey(slhdsa.SHA2_128f, nil); return err }, slhdsa.ErrInvalidKey},
		{"oversized private key", func() error {
			_, err := slhdsa.NewPrivateKey(slhdsa.SHA2_128f, make([]byte, 65))
			return err
		}, slhdsa.ErrInvalidKey},
		{"short public key", func() error { _, err := slhdsa.NewPublicKey(slhdsa.SHAKE_256s, nil); return err }, slhdsa.ErrInvalidKey},
		{"oversized public key", func() error {
			_, err := slhdsa.NewPublicKey(slhdsa.SHAKE_256s, make([]byte, 65))
			return err
		}, slhdsa.ErrInvalidKey},
		{"nil private key", func() error { _, err := nilPrivate.Sign(nil, ""); return err }, slhdsa.ErrInvalidKey},
		{"zero private key", func() error { _, err := new(slhdsa.PrivateKey).Sign(nil, ""); return err }, slhdsa.ErrInvalidKey},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if err := tc.call(); !errors.Is(err, tc.want) {
				t.Errorf("got %v, want %v", err, tc.want)
			}
		})
	}
}

func TestPrivateKeyRestoreRejectsInconsistentKeys(t *testing.T) {
	t.Parallel()
	const params = slhdsa.SHA2_256f
	private, _, err := slhdsa.GenerateKey(params)
	if err != nil {
		t.Fatal(err)
	}
	encoded := private.Bytes()
	n := len(encoded) / 4
	for _, tc := range []struct {
		name   string
		params slhdsa.Parameters
		offset int
	}{
		{"changed secret seed", params, 0},
		{"changed public seed", params, 2 * n},
		{"changed stored root", params, 3 * n},
		{"wrong hash family", slhdsa.SHAKE_256f, -1},
		{"wrong tree parameters", slhdsa.SHA2_256s, -1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			data := append([]byte(nil), encoded...)
			if tc.offset >= 0 {
				data[tc.offset] ^= 1
			}
			key, err := slhdsa.NewPrivateKey(tc.params, data)
			if key != nil || !errors.Is(err, slhdsa.ErrInvalidKey) {
				t.Errorf("NewPrivateKey returned key=%t, error=%v, want nil and ErrInvalidKey", key != nil, err)
			}
		})
	}
}

func TestACVPSignatures(t *testing.T) {
	t.Parallel()
	// Vectors: NIST ACVP [FIPS 205] pure external sigGen.
	data, err := os.ReadFile("testdata/acvp_verify.json")
	if err != nil {
		t.Fatal(err)
	}
	var vectors []struct {
		Params                               slhdsa.Parameters
		ID                                   int
		Private, Message, Context, Signature []byte
	}
	if err := json.Unmarshal(data, &vectors); err != nil {
		t.Fatal(err)
	}
	if len(vectors) != 12 {
		t.Fatalf("got %d vectors, want one per parameter set", len(vectors))
	}
	for _, v := range vectors {
		t.Run(fmt.Sprintf("%s/%d", v.Params, v.ID), func(t *testing.T) {
			priv, err := slhdsa.NewPrivateKey(v.Params, v.Private)
			if err != nil {
				t.Fatal(err)
			}
			if subtle.ConstantTimeCompare(priv.Bytes(), v.Private) != 1 {
				t.Error("private key encoding differs from the ACVP reference")
			}
			pub := priv.Public()
			if subtle.ConstantTimeCompare(pub.Bytes(), v.Private[len(v.Private)/2:]) != 1 {
				t.Error("public key encoding differs from the ACVP reference")
			}
			if !pub.Verify(v.Signature, v.Message, string(v.Context)) {
				t.Error("valid ACVP signature was rejected")
			}
		})
	}
}
