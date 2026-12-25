package jwkutil

import (
	"crypto"
	"crypto/elliptic"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"math/big"
	"strings"
	"testing"

	"github.com/bperin/trust/crypto/ed25519"
	"github.com/bperin/trust/crypto/secp256k1"
	"github.com/bperin/trust/signature"
)

// attackSecp256k1N is the secp256k1 group order used to build high-s signatures.
var attackSecp256k1N = func() *big.Int {
	n, _ := new(big.Int).SetString("fffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141", 16)
	return n
}()

// attackToken joins a header, payload, and signature into compact JWS form.
func attackToken(header string, payload, sig []byte) string {
	return b64u([]byte(header)) + "." + b64u(payload) + "." + b64u(sig)
}

// attackKeyFor returns the round-trip key pair for alg.
func attackKeyFor(t *testing.T, keys []roundTripKey, alg string) roundTripKey {
	t.Helper()
	for _, k := range keys {
		if k.alg == alg {
			return k
		}
	}
	t.Fatalf("no key for %s", alg)
	return roundTripKey{}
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
		return attackSecp256k1N, 32
	default:
		t.Fatalf("no curve order for %s", alg.JOSE())
		return nil, 0
	}
}

// attackHighSFixed rewrites a fixed-width r||s signature to its high-s counterpart.
func attackHighSFixed(t *testing.T, alg signature.Algorithm, sig []byte) []byte {
	t.Helper()
	n, size := attackCurveOrder(t, alg)
	if len(sig) != 2*size {
		t.Fatalf("signature length = %d, want %d for %s", len(sig), 2*size, alg.JOSE())
	}
	out := append([]byte(nil), sig...)
	s := new(big.Int).SetBytes(out[size:])
	half := new(big.Int).Rsh(n, 1)
	if s.Cmp(half) <= 0 {
		s = new(big.Int).Sub(n, s)
	}
	s.FillBytes(out[size:])
	return out
}

// attackJWKBytes marshals m as a JWK, failing the test on error.
func attackJWKBytes(t *testing.T, m map[string]any) []byte {
	t.Helper()
	data, err := json.Marshal(m)
	if err != nil {
		t.Fatalf("marshal JWK: %v", err)
	}
	return data
}

// attackCallNoPanic runs fn and reports a recovered panic as a test failure.
func attackCallNoPanic(t *testing.T, fn func() error) (err error) {
	t.Helper()
	defer func() {
		if r := recover(); r != nil {
			t.Errorf("call panicked: %v, want a rejection error", r)
			err = nil
		}
	}()
	return fn()
}

// TestAttackJWSAlgorithmConfusion verifies every cross-algorithm JWS key pair is rejected with ErrAlgMismatch.
func TestAttackJWSAlgorithmConfusion(t *testing.T) {
	t.Parallel()
	keys := roundTripKeys(t)
	payload := validClaims(t)

	for _, signer := range keys {
		signer := signer
		token, err := Sign(payload, signer.priv, SignOptions{Algorithm: signer.alg})
		if err != nil {
			t.Fatalf("sign %s token: got %v, want nil", signer.alg, err)
		}
		for _, verifier := range keys {
			if verifier.alg == signer.alg {
				continue
			}
			verifier := verifier
			t.Run(signer.alg+"_token_with_"+verifier.alg+"_key", func(t *testing.T) {
				_, err := VerifySignature(token, verifier.pub, VerifyOptions{})
				if got, want := errors.Is(err, ErrAlgMismatch), true; got != want {
					t.Errorf("VerifySignature(%s token, %s key): got error %v, want errors.Is(_, %v) = %v", signer.alg, verifier.alg, err, ErrAlgMismatch, want)
				}
			})
		}
	}

	edToken, err := Sign(payload, attackKeyFor(t, keys, "EdDSA").priv, SignOptions{Algorithm: "EdDSA"})
	if err != nil {
		t.Fatalf("sign EdDSA token: got %v, want nil", err)
	}
	t.Run("caller_alg_pin_cannot_rescue_cross_alg_key", func(t *testing.T) {
		_, err := VerifySignature(edToken, attackKeyFor(t, keys, "ES256K").pub, VerifyOptions{Algorithm: "EdDSA"})
		if got, want := errors.Is(err, ErrAlgMismatch), true; got != want {
			t.Errorf("VerifySignature(EdDSA token, ES256K key, pinned EdDSA): got error %v, want errors.Is(_, %v) = %v", err, ErrAlgMismatch, want)
		}
	})
}

// TestAttackJWSAlgNoneAndEmptySignature verifies alg none, empty signatures, and malformed headers are rejected.
func TestAttackJWSAlgNoneAndEmptySignature(t *testing.T) {
	t.Parallel()
	keys := roundTripKeys(t)
	ed := attackKeyFor(t, keys, "EdDSA")
	k1 := attackKeyFor(t, keys, "ES256K")
	edRaw := edPubRaw(t, ed.pub)
	payload := []byte(`{"sub":"x"}`)

	validToken, err := Sign(payload, ed.priv, SignOptions{Algorithm: "EdDSA"})
	if err != nil {
		t.Fatalf("sign EdDSA token: got %v, want nil", err)
	}
	sigBytes, err := base64.RawURLEncoding.DecodeString(strings.Split(validToken, ".")[2])
	if err != nil {
		t.Fatalf("decode valid signature: got %v, want nil", err)
	}
	tamperedSig := append([]byte(nil), sigBytes...)
	tamperedSig[0] ^= 0xff

	hsHeader := b64u([]byte(`{"alg":"HS256"}`))
	hsPayload := b64u(payload)
	mac := hmac.New(sha256.New, edRaw)
	mac.Write([]byte(hsHeader + "." + hsPayload))
	hsToken := hsHeader + "." + hsPayload + "." + b64u(mac.Sum(nil))

	tests := []struct {
		name    string
		token   string
		key     crypto.PublicKey
		opts    VerifyOptions
		wantErr error
	}{
		{name: "alg none empty signature", token: attackToken(`{"alg":"none"}`, payload, nil), key: ed.pub, wantErr: ErrAlgNone},
		{name: "alg none junk signature", token: attackToken(`{"alg":"none"}`, payload, []byte("junk")), key: ed.pub, wantErr: ErrAlgNone},
		{name: "alg None case variant", token: attackToken(`{"alg":"None"}`, payload, nil), key: ed.pub, wantErr: ErrAlgMismatch},
		{name: "alg NONE case variant", token: attackToken(`{"alg":"NONE"}`, payload, nil), key: ed.pub, wantErr: ErrAlgMismatch},
		{name: "EdDSA empty signature", token: attackToken(`{"alg":"EdDSA"}`, payload, nil), key: ed.pub, wantErr: ErrInvalidSignature},
		{name: "EdDSA one byte signature", token: attackToken(`{"alg":"EdDSA"}`, payload, []byte{0x01}), key: ed.pub, wantErr: ErrInvalidSignature},
		{name: "EdDSA all zero signature", token: attackToken(`{"alg":"EdDSA"}`, payload, make([]byte, 64)), key: ed.pub, wantErr: ErrInvalidSignature},
		{name: "ES256K empty signature", token: attackToken(`{"alg":"ES256K"}`, payload, nil), key: k1.pub, wantErr: ErrInvalidSignature},
		{name: "EdDSA flipped signature byte", token: attackToken(`{"alg":"EdDSA"}`, payload, tamperedSig), key: ed.pub, wantErr: ErrInvalidSignature},
		{name: "alg missing", token: attackToken(`{"typ":"JWT"}`, payload, sigBytes), key: ed.pub, wantErr: ErrMissingMember},
		{name: "alg not a string", token: attackToken(`{"alg":123}`, payload, sigBytes), key: ed.pub, wantErr: ErrInvalidMember},
		{name: "signature segment missing", token: b64u([]byte(`{"alg":"EdDSA"}`)) + "." + b64u(payload), key: ed.pub, wantErr: ErrMalformedJWS},
		{name: "empty token", token: "", key: ed.pub, wantErr: ErrMalformedJWS},
		{name: "HS256 forged with public key bytes", token: hsToken, key: ed.pub, wantErr: ErrAlgMismatch},
		{name: "nil verifier key", token: validToken, key: nil, wantErr: ErrUnsupportedAlg},
		{name: "crit header unsupported", token: attackToken(`{"alg":"EdDSA","crit":["b64"]}`, payload, sigBytes), key: ed.pub, wantErr: ErrCritUnsupported},
		{name: "header not an object", token: attackToken(`[1,2,3]`, payload, sigBytes), key: ed.pub, wantErr: ErrInvalidMember},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := VerifySignature(tt.token, tt.key, tt.opts)
			if got, want := errors.Is(err, tt.wantErr), true; got != want {
				t.Errorf("VerifySignature(%s): got error %v, want errors.Is(_, %v) = %v", tt.name, err, tt.wantErr, want)
			}
		})
	}
}

// edPubRaw returns the raw Ed25519 public key bytes for k.
func edPubRaw(t *testing.T, k crypto.PublicKey) []byte {
	t.Helper()
	pub, ok := k.(*ed25519.PublicKey)
	if !ok {
		t.Fatalf("key type = %T, want *ed25519.PublicKey", k)
	}
	b := pub.Bytes()
	return append([]byte(nil), b[:]...)
}

// TestAttackJWSKeySubstitution verifies a valid signature cannot be re-pointed at another key or payload.
func TestAttackJWSKeySubstitution(t *testing.T) {
	t.Parallel()
	keys := roundTripKeys(t)
	ed := attackKeyFor(t, keys, "EdDSA")
	// roundTripKeys yields one Ed25519 key; generate a second independent one.
	priv2, pub2, err := ed25519.GenerateKey()
	if err != nil {
		t.Fatalf("generate second Ed25519 key: got %v, want nil", err)
	}
	payloadA := []byte(`{"sub":"alice"}`)
	payloadB := []byte(`{"sub":"mallory"}`)

	tokenA, err := Sign(payloadA, ed.priv, SignOptions{Algorithm: "EdDSA"})
	if err != nil {
		t.Fatalf("sign token A: got %v, want nil", err)
	}
	tokenB, err := Sign(payloadB, priv2, SignOptions{Algorithm: "EdDSA"})
	if err != nil {
		t.Fatalf("sign token B: got %v, want nil", err)
	}
	partsA := strings.Split(tokenA, ".")
	partsB := strings.Split(tokenB, ".")
	if len(partsA) != 3 || len(partsB) != 3 {
		t.Fatalf("token splits = %d/%d, want 3/3", len(partsA), len(partsB))
	}
	sigA, err := base64.RawURLEncoding.DecodeString(partsA[2])
	if err != nil {
		t.Fatalf("decode sig A: got %v, want nil", err)
	}
	flipped := append([]byte(nil), sigA...)
	flipped[len(flipped)-1] ^= 0x01

	tests := []struct {
		name    string
		token   string
		key     crypto.PublicKey
		wantErr error
	}{
		{name: "same algorithm substituted key", token: tokenA, key: pub2, wantErr: ErrInvalidSignature},
		{name: "signature transplanted onto other payload", token: partsA[0] + "." + partsB[1] + "." + partsA[2], key: ed.pub, wantErr: ErrInvalidSignature},
		{name: "other token signature on victim payload", token: partsA[0] + "." + partsA[1] + "." + partsB[2], key: ed.pub, wantErr: ErrInvalidSignature},
		{name: "flipped signature byte", token: partsA[0] + "." + partsA[1] + "." + b64u(flipped), key: ed.pub, wantErr: ErrInvalidSignature},
		{name: "cross algorithm substituted key", token: tokenA, key: attackKeyFor(t, keys, "ES256K").pub, wantErr: ErrAlgMismatch},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := VerifySignature(tt.token, tt.key, VerifyOptions{})
			if got, want := errors.Is(err, tt.wantErr), true; got != want {
				t.Errorf("VerifySignature(%s): got error %v, want errors.Is(_, %v) = %v", tt.name, err, tt.wantErr, want)
			}
		})
	}
}

// TestAttackJWSHighSMalleability verifies high-s ECDSA signatures are rejected as malleable.
func TestAttackJWSHighSMalleability(t *testing.T) {
	t.Parallel()
	keys := roundTripKeys(t)
	payload := []byte(`{"sub":"x"}`)
	algs := []signature.Algorithm{signature.AlgorithmES256, signature.AlgorithmES384, signature.AlgorithmES256K}

	for _, alg := range algs {
		alg := alg
		key := attackKeyFor(t, keys, alg.JOSE())
		token, err := Sign(payload, key.priv, SignOptions{Algorithm: alg.JOSE()})
		if err != nil {
			t.Fatalf("sign %s token: got %v, want nil", alg.JOSE(), err)
		}
		parts := strings.Split(token, ".")
		if len(parts) != 3 {
			t.Fatalf("%s token segments = %d, want 3", alg.JOSE(), len(parts))
		}
		sig, err := base64.RawURLEncoding.DecodeString(parts[2])
		if err != nil {
			t.Fatalf("decode %s signature: got %v, want nil", alg.JOSE(), err)
		}
		high := attackHighSFixed(t, alg, sig)
		highToken := parts[0] + "." + parts[1] + "." + b64u(high)
		flipped := append([]byte(nil), sig...)
		flipped[len(flipped)-1] ^= 0x01
		flippedToken := parts[0] + "." + parts[1] + "." + b64u(flipped)

		tests := []struct {
			name  string
			token string
		}{
			{name: "high_s_" + alg.JOSE(), token: highToken},
			{name: "flipped_signature_" + alg.JOSE(), token: flippedToken},
		}
		for _, tt := range tests {
			tt := tt
			t.Run(tt.name, func(t *testing.T) {
				_, err := VerifySignature(tt.token, key.pub, VerifyOptions{})
				if got, want := errors.Is(err, ErrInvalidSignature), true; got != want {
					t.Errorf("VerifySignature(%s): got error %v, want errors.Is(_, %v) = %v", tt.name, err, ErrInvalidSignature, want)
				}
			})
		}
	}
}

// TestAttackJWSJWKConfusion verifies JWK kty/crv declarations that contradict the key material are rejected.
func TestAttackJWSJWKConfusion(t *testing.T) {
	t.Parallel()
	keys := roundTripKeys(t)
	ed := attackKeyFor(t, keys, "EdDSA")
	p256 := attackKeyFor(t, keys, "ES256")
	k1 := attackKeyFor(t, keys, "ES256K")
	edRaw := edPubRaw(t, ed.pub)
	p256Raw := p256PubRaw(t, p256.pub)
	k1Raw := k1PubRaw(t, k1.pub)

	edToken := attackSignToken(t, ed.priv, "EdDSA")
	p256Token := attackSignToken(t, p256.priv, "ES256")
	k1Token := attackSignToken(t, k1.priv, "ES256K")

	tests := []struct {
		name    string
		token   string
		jwk     map[string]any
		wantErr error
	}{
		{
			name:    "OKP Ed25519 material declared alg ES256K",
			token:   edToken,
			jwk:     map[string]any{"kty": "OKP", "crv": "Ed25519", "alg": "ES256K", "x": b64u(edRaw)},
			wantErr: ErrAlgMismatch,
		},
		{
			name:    "OKP Ed25519 material declared alg ES256",
			token:   edToken,
			jwk:     map[string]any{"kty": "OKP", "crv": "Ed25519", "alg": "ES256", "x": b64u(edRaw)},
			wantErr: ErrAlgMismatch,
		},
		{
			name:    "EC kty with Ed25519 crv",
			token:   edToken,
			jwk:     map[string]any{"kty": "EC", "crv": "Ed25519", "x": b64u(edRaw), "y": b64u(edRaw)},
			wantErr: ErrUnsupportedCrv,
		},
		{
			name:    "EC P-256 with Ed25519 material",
			token:   edToken,
			jwk:     map[string]any{"kty": "EC", "crv": "P-256", "x": b64u(edRaw), "y": b64u(edRaw)},
			wantErr: ErrInvalidMember,
		},
		{
			name:    "EC P-256 with secp256k1 material",
			token:   k1Token,
			jwk:     map[string]any{"kty": "EC", "crv": "P-256", "x": b64u(k1Raw[1:33]), "y": b64u(k1Raw[33:65])},
			wantErr: ErrInvalidMember,
		},
		{
			name:    "EC P-256 with secp256k1 material and ES256K alg",
			token:   k1Token,
			jwk:     map[string]any{"kty": "EC", "crv": "P-256", "alg": "ES256K", "x": b64u(k1Raw[1:33]), "y": b64u(k1Raw[33:65])},
			wantErr: ErrAlgMismatch,
		},
		{
			name:    "EC secp256k1 with P-256 material and ES256 alg",
			token:   p256Token,
			jwk:     map[string]any{"kty": "EC", "crv": "secp256k1", "alg": "ES256", "x": b64u(p256Raw[:32]), "y": b64u(p256Raw[32:])},
			wantErr: ErrAlgMismatch,
		},
		{
			name:    "JWK alg none",
			token:   edToken,
			jwk:     map[string]any{"kty": "OKP", "crv": "Ed25519", "alg": "none", "x": b64u(edRaw)},
			wantErr: ErrAlgNone,
		},
		{
			name:    "JWK missing kty",
			token:   edToken,
			jwk:     map[string]any{"crv": "Ed25519", "x": b64u(edRaw)},
			wantErr: ErrMissingMember,
		},
		{
			name:    "valid JWK of a different key",
			token:   edToken,
			jwk:     map[string]any{"kty": "OKP", "crv": "Ed25519", "alg": "EdDSA", "x": b64u(attackOtherEdRaw(t))},
			wantErr: ErrInvalidSignature,
		},
	}

	for _, tt := range tests {
		tt := tt
		t.Run(tt.name, func(t *testing.T) {
			_, err := VerifyWithJWK(tt.token, attackJWKBytes(t, tt.jwk), VerifyOptions{})
			if got, want := errors.Is(err, tt.wantErr), true; got != want {
				t.Errorf("VerifyWithJWK(%s): got error %v, want errors.Is(_, %v) = %v", tt.name, err, tt.wantErr, want)
			}
		})
	}
}

// TestAttackJWKOffCurveSecp256k1NoPanic verifies off-curve secp256k1 JWK material is rejected without panicking.
func TestAttackJWKOffCurveSecp256k1NoPanic(t *testing.T) {
	t.Parallel()
	keys := roundTripKeys(t)
	ed := attackKeyFor(t, keys, "EdDSA")
	p256 := attackKeyFor(t, keys, "ES256")
	edRaw := edPubRaw(t, ed.pub)
	p256Raw := p256PubRaw(t, p256.pub)
	p256Token := attackSignToken(t, p256.priv, "ES256")
	edToken := attackSignToken(t, ed.priv, "EdDSA")

	jwks := []struct {
		name  string
		token string
		jwk   map[string]any
	}{
		{
			name:  "P-256 coordinates declared secp256k1",
			token: p256Token,
			jwk:   map[string]any{"kty": "EC", "crv": "secp256k1", "alg": "ES256K", "x": b64u(p256Raw[:32]), "y": b64u(p256Raw[32:])},
		},
		{
			name:  "Ed25519 coordinates declared secp256k1",
			token: edToken,
			jwk:   map[string]any{"kty": "EC", "crv": "secp256k1", "alg": "ES256K", "x": b64u(edRaw), "y": b64u(edRaw)},
		},
		{
			name:  "all ones coordinates declared secp256k1",
			token: p256Token,
			jwk:   map[string]any{"kty": "EC", "crv": "secp256k1", "x": b64u(bytesRepeat(0xff, 32)), "y": b64u(bytesRepeat(0xff, 32))},
		},
	}

	for _, tt := range jwks {
		tt := tt
		t.Run(tt.name+"/PublicFromJWK", func(t *testing.T) {
			err := attackCallNoPanic(t, func() error {
				_, err := PublicFromJWK(attackJWKBytes(t, tt.jwk))
				return err
			})
			if err == nil {
				t.Errorf("PublicFromJWK(%s): got nil error, want rejection", tt.name)
			}
		})
		t.Run(tt.name+"/VerifyWithJWK", func(t *testing.T) {
			err := attackCallNoPanic(t, func() error {
				_, err := VerifyWithJWK(tt.token, attackJWKBytes(t, tt.jwk), VerifyOptions{})
				return err
			})
			if err == nil {
				t.Errorf("VerifyWithJWK(%s): got nil error, want rejection", tt.name)
			}
		})
	}
}

// attackSignToken signs payload with priv under alg and fails the test on error.
func attackSignToken(t *testing.T, priv crypto.PrivateKey, alg string) string {
	t.Helper()
	token, err := Sign([]byte(`{"sub":"x"}`), priv, SignOptions{Algorithm: alg})
	if err != nil {
		t.Fatalf("sign %s token: got %v, want nil", alg, err)
	}
	return token
}

// p256PubRaw returns the uncompressed P-256 point for k.
func p256PubRaw(t *testing.T, k crypto.PublicKey) []byte {
	t.Helper()
	pub, ok := k.(interface {
		X() *big.Int
		Y() *big.Int
		Curve() elliptic.Curve
	})
	if !ok {
		t.Fatalf("key type = %T, want trust ECDSA public key", k)
	}
	field := pub.Curve().Params().BitSize / 8
	out := make([]byte, 0, 1+2*field)
	out = append(out, 0x04)
	out = append(out, fixedBig(pub.X(), field)...)
	out = append(out, fixedBig(pub.Y(), field)...)
	return out
}

// k1PubRaw returns the uncompressed secp256k1 point for k.
func k1PubRaw(t *testing.T, k crypto.PublicKey) []byte {
	t.Helper()
	pub, ok := k.(*secp256k1.PublicKey)
	if !ok {
		t.Fatalf("key type = %T, want *secp256k1.PublicKey", k)
	}
	out := pub.BytesUncompressed()
	return append([]byte(nil), out...)
}

// fixedBig encodes v big-endian in exactly size bytes.
func fixedBig(v *big.Int, size int) []byte {
	out := make([]byte, size)
	v.FillBytes(out)
	return out
}

// bytesRepeat returns n bytes all equal to b.
func bytesRepeat(b byte, n int) []byte {
	out := make([]byte, n)
	for i := range out {
		out[i] = b
	}
	return out
}

// attackOtherEdRaw returns the raw bytes of a fresh Ed25519 public key.
func attackOtherEdRaw(t *testing.T) []byte {
	t.Helper()
	_, pub, err := ed25519.GenerateKey()
	if err != nil {
		t.Fatalf("generate other Ed25519 key: got %v, want nil", err)
	}
	b := pub.Bytes()
	return append([]byte(nil), b[:]...)
}
