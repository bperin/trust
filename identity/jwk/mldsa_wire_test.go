package jwkutil

import (
	"crypto"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"github.com/bperin/trust/crypto/mldsa"
	"github.com/bperin/trust/signature"
	"github.com/veraison/go-cose"
)

// mldsaWireKey is one ML-DSA parameter set in the JWS and COSE wire test tables.
type mldsaWireKey struct {
	name    string
	alg     string
	coseAlg int64
	gen     func() (*mldsa.PrivateKey, *mldsa.PublicKey, error)
	priv    *mldsa.PrivateKey
	pub     *mldsa.PublicKey
}

// mldsaWireKeys generates a fresh key pair for ML-DSA-44, ML-DSA-65, and ML-DSA-87.
func mldsaWireKeys(t *testing.T) []mldsaWireKey {
	t.Helper()
	keys := []mldsaWireKey{
		{name: "ML-DSA-44", alg: "ML-DSA-44", coseAlg: AlgMLDSA44, gen: mldsa.GenerateKey44},
		{name: "ML-DSA-65", alg: "ML-DSA-65", coseAlg: AlgMLDSA65, gen: mldsa.GenerateKey65},
		{name: "ML-DSA-87", alg: "ML-DSA-87", coseAlg: AlgMLDSA87, gen: mldsa.GenerateKey87},
	}
	for i := range keys {
		priv, pub, err := keys[i].gen()
		if err != nil {
			t.Fatalf("generate %s key: got error %v, want nil", keys[i].name, err)
		}
		keys[i].priv, keys[i].pub = priv, pub
	}
	return keys
}

// mldsaJWSSegments splits a compact JWS into its three segments.
func mldsaJWSSegments(t *testing.T, token string) []string {
	t.Helper()
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		t.Fatalf("compact JWS: got %d segments, want 3 (token %q)", len(parts), token)
	}
	return parts
}

// TestMLDSAJWSSignVerifyRoundTrip checks ML-DSA JWS sign and verify for all three parameter sets.
func TestMLDSAJWSSignVerifyRoundTrip(t *testing.T) {
	t.Parallel()

	payload := validClaims(t)
	for _, key := range mldsaWireKeys(t) {
		t.Run(key.name, func(t *testing.T) {
			t.Parallel()

			token, err := Sign(payload, key.priv, SignOptions{
				Algorithm: key.alg,
				Headers:   map[string]any{"kid": "ml-dsa-key"},
			})
			if err != nil {
				t.Fatalf("Sign %s: got error %v, want nil", key.alg, err)
			}
			parts := mldsaJWSSegments(t, token)

			headerBytes, err := base64.RawURLEncoding.DecodeString(parts[0])
			if err != nil {
				t.Fatalf("decode %s header: got error %v, want nil", key.alg, err)
			}
			var header map[string]any
			if err := json.Unmarshal(headerBytes, &header); err != nil {
				t.Fatalf("unmarshal %s header: got error %v, want nil", key.alg, err)
			}
			if got := header["alg"]; got != key.alg {
				t.Errorf("JWS header alg %s: got %v, want %q", key.alg, got, key.alg)
			}
			if got := header["kid"]; got != "ml-dsa-key" {
				t.Errorf("JWS header kid %s: got %v, want %q", key.alg, got, "ml-dsa-key")
			}

			sig, err := base64.RawURLEncoding.DecodeString(parts[2])
			if err != nil {
				t.Fatalf("decode %s signature: got error %v, want nil", key.alg, err)
			}
			signingInput := parts[0] + "." + parts[1]
			if !key.pub.Verify(sig, []byte(signingInput)) {
				t.Errorf("ML-DSA signature over %s signing input: got false, want true", key.alg)
			}

			got, err := Verify(token, key.pub, VerifyOptions{
				Algorithm:        key.alg,
				ExpectedIssuer:   "example-issuer",
				ExpectedAudience: []string{"reader"},
			})
			if err != nil {
				t.Fatalf("Verify %s: got error %v, want nil", key.alg, err)
			}
			if string(got) != string(payload) {
				t.Errorf("Verify payload %s: got %q, want %q", key.alg, got, payload)
			}

			got, err = VerifySignature(token, key.pub, VerifyOptions{Algorithm: key.alg})
			if err != nil {
				t.Fatalf("VerifySignature %s: got error %v, want nil", key.alg, err)
			}
			if string(got) != string(payload) {
				t.Errorf("VerifySignature payload %s: got %q, want %q", key.alg, got, payload)
			}

			again, err := Sign(payload, key.priv, SignOptions{
				Algorithm: key.alg,
				Headers:   map[string]any{"kid": "ml-dsa-key"},
			})
			if err != nil {
				t.Fatalf("second Sign %s: got error %v, want nil", key.alg, err)
			}
			if again != token {
				t.Errorf("ML-DSA JWS determinism %s: got %q, want %q", key.alg, again, token)
			}
		})
	}
}

// TestMLDSAJWSVerifyWithAKPJWK checks ML-DSA tokens verify through the AKP JWK path.
func TestMLDSAJWSVerifyWithAKPJWK(t *testing.T) {
	t.Parallel()

	payload := validClaims(t)
	for _, key := range mldsaWireKeys(t) {
		t.Run(key.name, func(t *testing.T) {
			t.Parallel()

			token, err := Sign(payload, key.priv, SignOptions{Algorithm: key.alg})
			if err != nil {
				t.Fatalf("Sign %s: got error %v, want nil", key.alg, err)
			}
			jwkJSON, err := ToJWK(key.pub)
			if err != nil {
				t.Fatalf("ToJWK %s: got error %v, want nil", key.alg, err)
			}
			got, err := VerifyWithJWK(token, jwkJSON, VerifyOptions{Algorithm: key.alg})
			if err != nil {
				t.Fatalf("VerifyWithJWK %s: got error %v, want nil", key.alg, err)
			}
			if string(got) != string(payload) {
				t.Errorf("VerifyWithJWK payload %s: got %q, want %q", key.alg, got, payload)
			}
		})
	}
}

// TestMLDSAJWSTamperedPayloadAndSignatureRejected checks tampered ML-DSA JWS tokens are refused.
func TestMLDSAJWSTamperedPayloadAndSignatureRejected(t *testing.T) {
	t.Parallel()

	payload := validClaims(t)
	for _, key := range mldsaWireKeys(t) {
		t.Run(key.name, func(t *testing.T) {
			t.Parallel()

			token, err := Sign(payload, key.priv, SignOptions{Algorithm: key.alg})
			if err != nil {
				t.Fatalf("Sign %s: got error %v, want nil", key.alg, err)
			}
			parts := mldsaJWSSegments(t, token)

			sig, err := base64.RawURLEncoding.DecodeString(parts[2])
			if err != nil {
				t.Fatalf("decode %s signature: got error %v, want nil", key.alg, err)
			}
			if len(sig) == 0 {
				t.Fatalf("decode %s signature: got 0 bytes, want non-empty", key.alg)
			}
			flipped := append([]byte(nil), sig...)
			flipped[0] ^= 0xff

			tests := []struct {
				name    string
				token   string
				wantErr error
			}{
				{
					name:    "tampered payload",
					token:   parts[0] + "." + b64u([]byte(`{"iss":"example-issuer","exp":9999999999}`)) + "." + parts[2],
					wantErr: ErrInvalidSignature,
				},
				{
					name:    "tampered signature",
					token:   parts[0] + "." + parts[1] + "." + base64.RawURLEncoding.EncodeToString(flipped),
					wantErr: ErrInvalidSignature,
				},
				{
					name:    "empty signature",
					token:   parts[0] + "." + parts[1] + ".",
					wantErr: ErrInvalidSignature,
				},
			}
			for _, tt := range tests {
				t.Run(tt.name, func(t *testing.T) {
					got, err := VerifySignature(tt.token, key.pub, VerifyOptions{})
					if !errors.Is(err, tt.wantErr) {
						t.Errorf("VerifySignature %s %s: got error %v, want errors.Is(_, %v)", key.name, tt.name, err, tt.wantErr)
					}
					if got != nil {
						t.Errorf("VerifySignature %s %s: got payload %q, want nil", key.name, tt.name, got)
					}
				})
			}
		})
	}
}

// TestMLDSAJWSWrongKeyAndParameterSetRejected checks wrong keys and cross-set alg mismatches fail.
func TestMLDSAJWSWrongKeyAndParameterSetRejected(t *testing.T) {
	t.Parallel()

	payload := validClaims(t)
	keys := mldsaWireKeys(t)
	type verifyCase struct {
		name    string
		key     crypto.PublicKey
		opts    VerifyOptions
		wantErr error
	}
	for _, key := range keys {
		t.Run(key.name, func(t *testing.T) {
			t.Parallel()

			token, err := Sign(payload, key.priv, SignOptions{Algorithm: key.alg})
			if err != nil {
				t.Fatalf("Sign %s: got error %v, want nil", key.alg, err)
			}
			_, wrongPub, err := key.gen()
			if err != nil {
				t.Fatalf("generate wrong %s key: got error %v, want nil", key.name, err)
			}

			tests := []verifyCase{
				{
					name:    "wrong key same parameter set",
					key:     wrongPub,
					opts:    VerifyOptions{},
					wantErr: ErrInvalidSignature,
				},
			}
			for _, other := range keys {
				if other.name == key.name {
					continue
				}
				tests = append(tests,
					verifyCase{
						name:    "wrong parameter set key " + other.name,
						key:     other.pub,
						opts:    VerifyOptions{},
						wantErr: ErrAlgMismatch,
					},
					verifyCase{
						name:    "pinned wrong algorithm " + other.alg,
						key:     key.pub,
						opts:    VerifyOptions{Algorithm: other.alg},
						wantErr: ErrAlgMismatch,
					},
				)
			}
			for _, tt := range tests {
				t.Run(tt.name, func(t *testing.T) {
					got, err := Verify(token, tt.key, tt.opts)
					if !errors.Is(err, tt.wantErr) {
						t.Errorf("Verify %s %s: got error %v, want errors.Is(_, %v)", key.name, tt.name, err, tt.wantErr)
					}
					if got != nil {
						t.Errorf("Verify %s %s: got payload %q, want nil", key.name, tt.name, got)
					}
				})
			}

			for _, other := range keys {
				if other.name == key.name {
					continue
				}
				t.Run("Sign with wrong parameter set "+other.alg, func(t *testing.T) {
					_, err := Sign(payload, key.priv, SignOptions{Algorithm: other.alg})
					var mismatch *signature.ErrAlgMismatch
					if !errors.As(err, &mismatch) {
						t.Errorf("Sign %s with %s: got error %v, want *signature.ErrAlgMismatch", key.alg, other.alg, err)
					}
				})
			}
		})
	}
}

// TestMLDSACoseSignVerifyRoundTrip checks ML-DSA COSE sign and verify for all three parameter sets.
func TestMLDSACoseSignVerifyRoundTrip(t *testing.T) {
	t.Parallel()

	payload := []byte("ML-DSA COSE_Sign1 round-trip")
	for _, key := range mldsaWireKeys(t) {
		t.Run(key.name, func(t *testing.T) {
			t.Parallel()

			coseBytes, err := CoseSign(payload, key.priv, CoseSignOptions{Algorithm: key.coseAlg})
			if err != nil {
				t.Fatalf("CoseSign %s: got error %v, want nil", key.name, err)
			}
			if len(coseBytes) == 0 {
				t.Fatalf("CoseSign %s: got empty output, want non-empty COSE_Sign1", key.name)
			}

			got, err := CoseVerify(coseBytes, key.pub, CoseVerifyOptions{})
			if err != nil {
				t.Fatalf("CoseVerify %s: got error %v, want nil", key.name, err)
			}
			if subtle.ConstantTimeCompare(got, payload) != 1 {
				t.Errorf("CoseVerify payload %s: got %x, want %x", key.name, got, payload)
			}

			got, err = CoseVerify(coseBytes, key.pub, CoseVerifyOptions{Algorithm: key.coseAlg})
			if err != nil {
				t.Fatalf("CoseVerify %s pinned: got error %v, want nil", key.name, err)
			}
			if subtle.ConstantTimeCompare(got, payload) != 1 {
				t.Errorf("CoseVerify pinned payload %s: got %x, want %x", key.name, got, payload)
			}

			var msg cose.UntaggedSign1Message
			if err := msg.UnmarshalCBOR(coseBytes); err != nil {
				t.Fatalf("UnmarshalCBOR %s: got error %v, want nil", key.name, err)
			}
			alg, err := msg.Headers.Protected.Algorithm()
			if err != nil {
				t.Fatalf("COSE protected alg %s: got error %v, want nil", key.name, err)
			}
			if int64(alg) != key.coseAlg {
				t.Errorf("COSE protected alg %s: got %d, want %d", key.name, int64(alg), key.coseAlg)
			}
			// Let go-cose build the Sig_structure and check our ML-DSA signature over it.
			verifier := &mldsaCoseVerifier{alg: cose.Algorithm(key.coseAlg), key: key.pub}
			if err := msg.Verify(nil, verifier); err != nil {
				t.Errorf("COSE Sig_structure verify %s: got error %v, want nil", key.name, err)
			}
		})
	}
}

// TestMLDSACoseTamperAndWrongKeyRejected checks tampered, wrong-key, and wrong-set COSE inputs fail.
func TestMLDSACoseTamperAndWrongKeyRejected(t *testing.T) {
	t.Parallel()

	payload := []byte("ML-DSA COSE negative payload")
	keys := mldsaWireKeys(t)
	type verifyCase struct {
		name    string
		input   []byte
		key     crypto.PublicKey
		opts    CoseVerifyOptions
		wantErr error
	}
	for _, key := range keys {
		t.Run(key.name, func(t *testing.T) {
			t.Parallel()

			coseBytes, err := CoseSign(payload, key.priv, CoseSignOptions{Algorithm: key.coseAlg})
			if err != nil {
				t.Fatalf("CoseSign %s: got error %v, want nil", key.name, err)
			}
			_, wrongPub, err := key.gen()
			if err != nil {
				t.Fatalf("generate wrong %s key: got error %v, want nil", key.name, err)
			}

			tests := []verifyCase{
				{
					name:    "wrong key same parameter set",
					input:   coseBytes,
					key:     wrongPub,
					opts:    CoseVerifyOptions{},
					wantErr: ErrCoseInvalidSig,
				},
				{
					name:    "tampered payload",
					input:   tamperPayload(t, coseBytes, []byte("tampered payload")),
					key:     key.pub,
					opts:    CoseVerifyOptions{},
					wantErr: ErrCoseInvalidSig,
				},
				{
					name:    "tampered signature",
					input:   tamperSignature(t, coseBytes),
					key:     key.pub,
					opts:    CoseVerifyOptions{},
					wantErr: ErrCoseInvalidSig,
				},
			}
			for _, other := range keys {
				if other.name == key.name {
					continue
				}
				tests = append(tests,
					verifyCase{
						name:    "wrong parameter set key " + other.name,
						input:   coseBytes,
						key:     other.pub,
						opts:    CoseVerifyOptions{},
						wantErr: ErrAlgMismatch,
					},
					verifyCase{
						name:    "pinned wrong algorithm " + other.alg,
						input:   coseBytes,
						key:     key.pub,
						opts:    CoseVerifyOptions{Algorithm: other.coseAlg},
						wantErr: ErrAlgMismatch,
					},
				)
			}
			for _, tt := range tests {
				t.Run(tt.name, func(t *testing.T) {
					got, err := CoseVerify(tt.input, tt.key, tt.opts)
					if !errors.Is(err, tt.wantErr) {
						t.Errorf("CoseVerify %s %s: got error %v, want errors.Is(_, %v)", key.name, tt.name, err, tt.wantErr)
					}
					if got != nil {
						t.Errorf("CoseVerify %s %s: got payload %x, want nil", key.name, tt.name, got)
					}
				})
			}

			for _, other := range keys {
				if other.name == key.name {
					continue
				}
				t.Run("CoseSign with wrong parameter set "+other.alg, func(t *testing.T) {
					_, err := CoseSign(payload, key.priv, CoseSignOptions{Algorithm: other.coseAlg})
					if !errors.Is(err, ErrAlgMismatch) {
						t.Errorf("CoseSign %s with %d: got error %v, want errors.Is(_, ErrAlgMismatch)", key.alg, other.coseAlg, err)
					}
				})
			}
		})
	}
}
