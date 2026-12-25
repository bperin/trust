package claims

import (
	"crypto"
	"crypto/elliptic"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"strings"
	"testing"
	"time"

	"github.com/bperin/trust/crypto/ecdsa"
	"github.com/bperin/trust/crypto/ed25519"
	"github.com/bperin/trust/crypto/rsa"
	"github.com/bperin/trust/crypto/secp256k1"
	jwkutil "github.com/bperin/trust/identity/jwk"
	"github.com/bperin/trust/signature"
)

// attackClaimsKey is a generated key pair for one signature algorithm.
type attackClaimsKey struct {
	name string
	alg  signature.Algorithm
	priv crypto.PrivateKey
	pub  crypto.PublicKey
}

// attackClaimsKeys generates one key pair for every registered algorithm.
func attackClaimsKeys(t *testing.T) []attackClaimsKey {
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
	keys := []attackClaimsKey{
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
		keys = append(keys, attackClaimsKey{name: spec.name, alg: spec.alg, priv: priv, pub: pub})
	}
	return keys
}

// attackClaimsKeyByName returns the generated key for name.
func attackClaimsKeyByName(t *testing.T, keys []attackClaimsKey, name string) attackClaimsKey {
	t.Helper()
	for _, k := range keys {
		if k.name == name {
			return k
		}
	}
	t.Fatalf("no key named %s", name)
	return attackClaimsKey{}
}

// attackValidClaims returns a claims payload with a valid future expiry.
func attackValidClaims() Claims {
	return Claims{
		Issuer:    "did:trust:issuer",
		Subject:   "did:trust:subject",
		ExpiresAt: time.Now().Add(time.Hour).Unix(),
	}
}

// attackB64 encodes b as unpadded base64url.
func attackB64(b []byte) string {
	return base64.RawURLEncoding.EncodeToString(b)
}

// attackCompact joins header and payload segments with a signature segment.
func attackCompact(header string, payload, sig []byte) string {
	return attackB64([]byte(header)) + "." + attackB64(payload) + "." + attackB64(sig)
}

// attackVerify runs claims.Verify and reports whether the result is Valid.
func attackVerify(t *testing.T, token string, pub crypto.PublicKey, opts Options) (*Claims, error) {
	t.Helper()
	return Verify(token, pub, opts)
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

// attackSignedToken signs attackValidClaims and returns the token, its parts, and decoded signature.
func attackSignedToken(t *testing.T, key attackClaimsKey) (string, []string, []byte) {
	t.Helper()
	token, err := Sign(attackValidClaims(), key.priv, Options{})
	if err != nil {
		t.Fatalf("Sign(%s): got %v, want nil", key.name, err)
	}
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		t.Fatalf("token segments = %d, want 3", len(parts))
	}
	sig, err := base64.RawURLEncoding.DecodeString(parts[2])
	if err != nil {
		t.Fatalf("decode signature: got %v, want nil", err)
	}
	return token, parts, sig
}

// TestAttackClaimsAlgorithmConfusion verifies every cross-algorithm key pair is rejected with ErrAlgMismatch.
func TestAttackClaimsAlgorithmConfusion(t *testing.T) {
	t.Parallel()
	keys := attackClaimsKeys(t)
	for _, signer := range keys {
		signer := signer
		token, err := Sign(attackValidClaims(), signer.priv, Options{})
		if err != nil {
			t.Fatalf("Sign(%s): got %v, want nil", signer.name, err)
		}
		for _, verifier := range keys {
			if verifier.name == signer.name {
				continue
			}
			verifier := verifier
			t.Run(signer.name+"_token_with_"+verifier.name+"_key", func(t *testing.T) {
				variants := []struct {
					name string
					opts Options
				}{
					{name: "unpinned"},
					{name: "whitelist_permits_token_alg", opts: Options{AllowedAlgorithms: []string{signer.name}}},
					{name: "alg_pinned_to_token_alg", opts: Options{Algorithm: signer.name}},
				}
				for _, v := range variants {
					t.Run(v.name, func(t *testing.T) {
						_, err := attackVerify(t, token, verifier.pub, v.opts)
						if got, want := errors.Is(err, jwkutil.ErrAlgMismatch), true; got != want {
							t.Errorf("Verify(%s token, %s key, %s): got error %v, want errors.Is(_, %v) = %v", signer.name, verifier.name, v.name, err, jwkutil.ErrAlgMismatch, want)
						}
					})
				}
			})
		}
	}

	ed := attackClaimsKeyByName(t, keys, "EdDSA")
	edToken, _, _ := attackSignedToken(t, ed)
	hsPayload := attackB64([]byte(`{"iss":"did:trust:issuer","exp":4102444800}`))
	hsHeader := attackB64([]byte(`{"alg":"HS256"}`))
	mac := hmac.New(sha256.New, []byte(fmt.Sprintf("%v", ed.pub)))
	mac.Write([]byte(hsHeader + "." + hsPayload))
	hsToken := hsHeader + "." + hsPayload + "." + attackB64(mac.Sum(nil))
	t.Logf("ed token len=%d hs token len=%d", len(edToken), len(hsToken))

	tests := []struct {
		name    string
		token   string
		opts    Options
		wantErr error
	}{
		{name: "HS256 public key as HMAC secret unpinned", token: hsToken, opts: Options{}, wantErr: jwkutil.ErrAlgMismatch},
		{name: "HS256 public key as HMAC secret whitelisted", token: hsToken, opts: Options{AllowedAlgorithms: []string{"HS256"}}, wantErr: jwkutil.ErrAlgMismatch},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := attackVerify(t, tt.token, ed.pub, tt.opts)
			if got, want := errors.Is(err, tt.wantErr), true; got != want {
				t.Errorf("Verify(%s): got error %v, want errors.Is(_, %v) = %v", tt.name, err, tt.wantErr, want)
			}
		})
	}
}

// TestAttackClaimsAlgNoneAndEmptySignature verifies alg none, empty signatures, and malformed tokens are rejected.
func TestAttackClaimsAlgNoneAndEmptySignature(t *testing.T) {
	t.Parallel()
	keys := attackClaimsKeys(t)
	ed := attackClaimsKeyByName(t, keys, "EdDSA")
	k1 := attackClaimsKeyByName(t, keys, "ES256K")
	token, parts, sig := attackSignedToken(t, ed)
	payload := []byte(`{"iss":"did:trust:issuer","exp":4102444800}`)
	tampered := append([]byte(nil), sig...)
	tampered[0] ^= 0xff

	tests := []struct {
		name    string
		token   string
		key     crypto.PublicKey
		opts    Options
		wantErr error
	}{
		{name: "alg none empty signature", token: attackCompact(`{"alg":"none"}`, payload, nil), key: ed.pub, wantErr: ErrAlgNone},
		{name: "alg none junk signature", token: attackCompact(`{"alg":"none"}`, payload, []byte("junk")), key: ed.pub, wantErr: ErrAlgNone},
		{name: "alg none even if whitelisted", token: attackCompact(`{"alg":"none"}`, payload, nil), key: ed.pub, opts: Options{AllowedAlgorithms: []string{"none"}}, wantErr: ErrAlgNone},
		{name: "alg None case variant", token: attackCompact(`{"alg":"None"}`, payload, nil), key: ed.pub, wantErr: jwkutil.ErrAlgMismatch},
		{name: "alg NONE case variant", token: attackCompact(`{"alg":"NONE"}`, payload, nil), key: ed.pub, wantErr: jwkutil.ErrAlgMismatch},
		{name: "alg None rejected by whitelist first", token: attackCompact(`{"alg":"None"}`, payload, sig), key: ed.pub, opts: Options{AllowedAlgorithms: []string{"EdDSA"}}, wantErr: ErrAlgNotAllowed},
		{name: "EdDSA empty signature", token: attackCompact(`{"alg":"EdDSA"}`, payload, nil), key: ed.pub, wantErr: jwkutil.ErrInvalidSignature},
		{name: "EdDSA all zero signature", token: attackCompact(`{"alg":"EdDSA"}`, payload, make([]byte, 64)), key: ed.pub, wantErr: jwkutil.ErrInvalidSignature},
		{name: "EdDSA flipped signature byte", token: parts[0] + "." + parts[1] + "." + attackB64(tampered), key: ed.pub, wantErr: jwkutil.ErrInvalidSignature},
		{name: "ES256K empty signature", token: attackCompact(`{"alg":"ES256K"}`, payload, nil), key: k1.pub, wantErr: jwkutil.ErrInvalidSignature},
		{name: "signature segment missing", token: parts[0] + "." + parts[1], key: ed.pub, wantErr: ErrMalformedJWT},
		{name: "empty token", token: "", key: ed.pub, wantErr: ErrMalformedJWT},
		{name: "header not base64url", token: "!.x.y", key: ed.pub, wantErr: ErrMalformedJWT},
		{name: "header not json", token: attackCompact(`[1,2,3]`, payload, sig), key: ed.pub, wantErr: ErrMalformedJWT},
		{name: "alg missing", token: attackCompact(`{"typ":"JWT"}`, payload, sig), key: ed.pub, wantErr: jwkutil.ErrMissingMember},
		{name: "alg not a string", token: attackCompact(`{"alg":123}`, payload, sig), key: ed.pub, wantErr: jwkutil.ErrInvalidMember},
		{name: "crit header unsupported", token: attackCompact(`{"alg":"EdDSA","crit":["b64"]}`, payload, sig), key: ed.pub, wantErr: jwkutil.ErrCritUnsupported},
		{name: "nil verifier key with valid token", token: token, key: nil, wantErr: jwkutil.ErrUnsupportedAlg},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			claims, err := attackVerify(t, tt.token, tt.key, tt.opts)
			if got, want := errors.Is(err, tt.wantErr), true; got != want {
				t.Errorf("Verify(%s): got error %v, want errors.Is(_, %v) = %v", tt.name, err, tt.wantErr, want)
			}
			if claims != nil {
				t.Errorf("Verify(%s): got non-nil claims %+v, want nil on rejection", tt.name, claims)
			}
		})
	}
}

// TestAttackClaimsKeySubstitution verifies a token cannot be re-pointed at another key or payload.
func TestAttackClaimsKeySubstitution(t *testing.T) {
	t.Parallel()
	keys := attackClaimsKeys(t)
	ed := attackClaimsKeyByName(t, keys, "EdDSA")
	otherPriv, otherPub, err := ed25519.GenerateKey()
	if err != nil {
		t.Fatalf("generate second Ed25519 key: got %v, want nil", err)
	}
	tokenA, partsA, sigA := attackSignedToken(t, ed)
	otherClaims, err := json.Marshal(Claims{Issuer: "did:trust:issuer", Subject: "did:trust:mallory", ExpiresAt: time.Now().Add(time.Hour).Unix()})
	if err != nil {
		t.Fatalf("marshal other claims: got %v, want nil", err)
	}
	otherToken, err := Sign(Claims{Issuer: "did:trust:issuer", Subject: "did:trust:mallory", ExpiresAt: time.Now().Add(time.Hour).Unix()}, otherPriv, Options{})
	if err != nil {
		t.Fatalf("Sign(other): got %v, want nil", err)
	}
	partsOther := strings.Split(otherToken, ".")
	if len(partsOther) != 3 {
		t.Fatalf("other token segments = %d, want 3", len(partsOther))
	}
	flipped := append([]byte(nil), sigA...)
	flipped[len(flipped)-1] ^= 0x01

	// A different signer claiming the victim issuer and subject.
	attackerToken, err := Sign(attackValidClaims(), otherPriv, Options{})
	if err != nil {
		t.Fatalf("Sign(attacker): got %v, want nil", err)
	}

	tests := []struct {
		name    string
		token   string
		key     crypto.PublicKey
		opts    Options
		wantErr error
	}{
		{name: "same algorithm substituted key", token: tokenA, key: otherPub, wantErr: jwkutil.ErrInvalidSignature},
		{name: "attacker signed claims verified with victim key", token: attackerToken, key: ed.pub, wantErr: jwkutil.ErrInvalidSignature},
		{name: "payload swapped keeping signature", token: partsA[0] + "." + attackB64(otherClaims) + "." + partsA[2], key: ed.pub, wantErr: jwkutil.ErrInvalidSignature},
		{name: "other token signature on victim payload", token: partsA[0] + "." + partsA[1] + "." + partsOther[2], key: ed.pub, wantErr: jwkutil.ErrInvalidSignature},
		{name: "victim signature on other payload", token: partsOther[0] + "." + partsOther[1] + "." + partsA[2], key: ed.pub, wantErr: jwkutil.ErrInvalidSignature},
		{name: "flipped signature byte", token: partsA[0] + "." + partsA[1] + "." + attackB64(flipped), key: ed.pub, wantErr: jwkutil.ErrInvalidSignature},
		{name: "cross algorithm substituted key", token: tokenA, key: attackClaimsKeyByName(t, keys, "ES256K").pub, wantErr: jwkutil.ErrAlgMismatch},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := attackVerify(t, tt.token, tt.key, tt.opts)
			if got, want := errors.Is(err, tt.wantErr), true; got != want {
				t.Errorf("Verify(%s): got error %v, want errors.Is(_, %v) = %v", tt.name, err, tt.wantErr, want)
			}
		})
	}
}

// TestAttackClaimsHighSMalleability verifies high-s ECDSA JWT signatures are rejected as malleable.
func TestAttackClaimsHighSMalleability(t *testing.T) {
	t.Parallel()
	keys := attackClaimsKeys(t)
	algs := []signature.Algorithm{signature.AlgorithmES256, signature.AlgorithmES384, signature.AlgorithmES256K}
	for _, alg := range algs {
		alg := alg
		var key attackClaimsKey
		for _, k := range keys {
			if k.alg == alg {
				key = k
				break
			}
		}
		_, parts, sig := attackSignedToken(t, key)
		high := attackHighSFixed(t, alg, sig)
		highToken := parts[0] + "." + parts[1] + "." + attackB64(high)
		flipped := append([]byte(nil), sig...)
		flipped[len(flipped)-1] ^= 0x01
		flippedToken := parts[0] + "." + parts[1] + "." + attackB64(flipped)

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
				_, err := attackVerify(t, tt.token, key.pub, Options{})
				if got, want := errors.Is(err, jwkutil.ErrInvalidSignature), true; got != want {
					t.Errorf("Verify(%s): got error %v, want errors.Is(_, %v) = %v", tt.name, err, jwkutil.ErrInvalidSignature, want)
				}
			})
		}
	}
}

// TestAttackClaimsJWKConfusion verifies JWK kty/crv contradictions are rejected by VerifyWithJWK.
func TestAttackClaimsJWKConfusion(t *testing.T) {
	t.Parallel()
	keys := attackClaimsKeys(t)
	ed := attackClaimsKeyByName(t, keys, "EdDSA")
	p256 := attackClaimsKeyByName(t, keys, "ES256")
	k1 := attackClaimsKeyByName(t, keys, "ES256K")
	edRaw := attackEdRaw(t, ed.pub)
	p256Raw := attackECRaw(t, p256.pub)
	k1Raw := attackSecpRaw(t, k1.pub)

	edToken, _, _ := attackSignedToken(t, ed)
	p256Token, _, _ := attackSignedToken(t, p256)
	k1Token, _, _ := attackSignedToken(t, k1)
	otherPriv, _, err := ed25519.GenerateKey()
	if err != nil {
		t.Fatalf("generate other Ed25519 key: got %v, want nil", err)
	}
	otherToken, err := Sign(attackValidClaims(), otherPriv, Options{})
	if err != nil {
		t.Fatalf("Sign(other): got %v, want nil", err)
	}

	tests := []struct {
		name    string
		token   string
		jwk     map[string]any
		wantErr error
	}{
		{
			name:    "OKP Ed25519 material declared alg ES256K",
			token:   edToken,
			jwk:     map[string]any{"kty": "OKP", "crv": "Ed25519", "alg": "ES256K", "x": attackB64(edRaw)},
			wantErr: jwkutil.ErrAlgMismatch,
		},
		{
			name:    "EC kty with Ed25519 crv",
			token:   edToken,
			jwk:     map[string]any{"kty": "EC", "crv": "Ed25519", "x": attackB64(edRaw), "y": attackB64(edRaw)},
			wantErr: jwkutil.ErrUnsupportedCrv,
		},
		{
			name:    "EC P-256 with Ed25519 material",
			token:   edToken,
			jwk:     map[string]any{"kty": "EC", "crv": "P-256", "x": attackB64(edRaw), "y": attackB64(edRaw)},
			wantErr: jwkutil.ErrInvalidMember,
		},
		{
			name:    "EC P-256 with secp256k1 material",
			token:   k1Token,
			jwk:     map[string]any{"kty": "EC", "crv": "P-256", "x": attackB64(k1Raw[1:33]), "y": attackB64(k1Raw[33:65])},
			wantErr: jwkutil.ErrInvalidMember,
		},
		{
			name:    "EC P-256 with secp256k1 material and ES256K alg",
			token:   k1Token,
			jwk:     map[string]any{"kty": "EC", "crv": "P-256", "alg": "ES256K", "x": attackB64(k1Raw[1:33]), "y": attackB64(k1Raw[33:65])},
			wantErr: jwkutil.ErrAlgMismatch,
		},
		{
			name:    "EC secp256k1 with P-256 material and ES256 alg",
			token:   p256Token,
			jwk:     map[string]any{"kty": "EC", "crv": "secp256k1", "alg": "ES256", "x": attackB64(p256Raw[:32]), "y": attackB64(p256Raw[32:])},
			wantErr: jwkutil.ErrAlgMismatch,
		},
		{
			name:    "JWK alg none",
			token:   edToken,
			jwk:     map[string]any{"kty": "OKP", "crv": "Ed25519", "alg": "none", "x": attackB64(edRaw)},
			wantErr: jwkutil.ErrAlgNone,
		},
		{
			name:    "JWK missing kty",
			token:   edToken,
			jwk:     map[string]any{"crv": "Ed25519", "x": attackB64(edRaw)},
			wantErr: jwkutil.ErrMissingMember,
		},
		{
			name:    "valid JWK of a different key",
			token:   otherToken,
			jwk:     map[string]any{"kty": "OKP", "crv": "Ed25519", "alg": "EdDSA", "x": attackB64(edRaw)},
			wantErr: jwkutil.ErrInvalidSignature,
		},
	}
	for _, tt := range tests {
		tt := tt
		t.Run(tt.name, func(t *testing.T) {
			data, err := json.Marshal(tt.jwk)
			if err != nil {
				t.Fatalf("marshal JWK: got %v, want nil", err)
			}
			_, err = VerifyWithJWK(tt.token, data, Options{})
			if got, want := errors.Is(err, tt.wantErr), true; got != want {
				t.Errorf("VerifyWithJWK(%s): got error %v, want errors.Is(_, %v) = %v", tt.name, err, tt.wantErr, want)
			}
		})
	}
}

// TestAttackClaimsVerifyWithJWKOffCurveNoPanic verifies off-curve secp256k1 JWK material is rejected without panicking.
func TestAttackClaimsVerifyWithJWKOffCurveNoPanic(t *testing.T) {
	t.Parallel()
	keys := attackClaimsKeys(t)
	ed := attackClaimsKeyByName(t, keys, "EdDSA")
	p256 := attackClaimsKeyByName(t, keys, "ES256")
	edRaw := attackEdRaw(t, ed.pub)
	p256Raw := attackECRaw(t, p256.pub)
	p256Token, _, _ := attackSignedToken(t, p256)
	edToken, _, _ := attackSignedToken(t, ed)

	tests := []struct {
		name  string
		token string
		jwk   map[string]any
	}{
		{
			name:  "P-256 coordinates declared secp256k1",
			token: p256Token,
			jwk:   map[string]any{"kty": "EC", "crv": "secp256k1", "alg": "ES256K", "x": attackB64(p256Raw[:32]), "y": attackB64(p256Raw[32:])},
		},
		{
			name:  "Ed25519 coordinates declared secp256k1",
			token: edToken,
			jwk:   map[string]any{"kty": "EC", "crv": "secp256k1", "alg": "ES256K", "x": attackB64(edRaw), "y": attackB64(edRaw)},
		},
	}
	for _, tt := range tests {
		tt := tt
		t.Run(tt.name, func(t *testing.T) {
			data, err := json.Marshal(tt.jwk)
			if err != nil {
				t.Fatalf("marshal JWK: got %v, want nil", err)
			}
			var gotErr error
			func() {
				defer func() {
					if r := recover(); r != nil {
						t.Errorf("VerifyWithJWK(%s) panicked: %v, want a rejection error", tt.name, r)
					}
				}()
				_, gotErr = VerifyWithJWK(tt.token, data, Options{})
			}()
			if gotErr == nil {
				t.Errorf("VerifyWithJWK(%s): got nil error, want rejection", tt.name)
			}
		})
	}
}

// TestAttackClaimsRequiredInputs verifies omitted entrypoint inputs and non-claims payloads are rejected.
func TestAttackClaimsRequiredInputs(t *testing.T) {
	t.Parallel()
	keys := attackClaimsKeys(t)
	ed := attackClaimsKeyByName(t, keys, "EdDSA")
	validToken, _, _ := attackSignedToken(t, ed)
	opaque, err := Sign(Claims{Issuer: "did:trust:issuer", Extra: map[string]any{"x": 1}}, ed.priv, Options{})
	if err != nil {
		t.Fatalf("Sign(valid): got %v, want nil", err)
	}

	// A correctly signed token whose payload is not a JSON claims object.
	badPayload, err := attackSignedPayload(t, ed.priv, []byte(`not-json`))
	if err != nil {
		t.Fatalf("sign non-JSON payload: got %v, want nil", err)
	}

	tests := []struct {
		name    string
		token   string
		key     crypto.PublicKey
		opts    Options
		wantErr error
	}{
		{name: "empty token", token: "", key: ed.pub, wantErr: ErrMalformedJWT},
		{name: "nil verifier key", token: validToken, key: nil, wantErr: jwkutil.ErrUnsupportedAlg},
		{name: "alg none with nil key still rejected as none", token: attackCompact(`{"alg":"none"}`, []byte(`{}`), nil), key: nil, wantErr: ErrAlgNone},
		{name: "non-JSON payload signed validly", token: badPayload, key: ed.pub, wantErr: ErrInvalid},
		{name: "valid token is accepted", token: validToken, key: ed.pub, wantErr: nil},
		{name: "signed claims with extra map round-trips", token: opaque, key: ed.pub, wantErr: nil},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			claims, err := attackVerify(t, tt.token, tt.key, tt.opts)
			if tt.wantErr == nil {
				if err != nil {
					t.Errorf("Verify(%s): got error %v, want nil", tt.name, err)
				}
				if claims == nil {
					t.Errorf("Verify(%s): got nil claims, want non-nil", tt.name)
				}
				return
			}
			if got, want := errors.Is(err, tt.wantErr), true; got != want {
				t.Errorf("Verify(%s): got error %v, want errors.Is(_, %v) = %v", tt.name, err, tt.wantErr, want)
			}
			if claims != nil {
				t.Errorf("Verify(%s): got non-nil claims, want nil on rejection", tt.name)
			}
		})
	}

	// Sign with a nil private key is an error, not a panic.
	t.Run("Sign nil private key", func(t *testing.T) {
		_, err := Sign(attackValidClaims(), nil, Options{})
		if err == nil {
			t.Errorf("Sign(nil key): got nil error, want rejection")
		}
	})
}

// attackSignedPayload signs arbitrary payload bytes under an EdDSA key.
func attackSignedPayload(t *testing.T, priv crypto.PrivateKey, payload []byte) (string, error) {
	t.Helper()
	return jwkutil.Sign(payload, priv, jwkutil.SignOptions{Algorithm: "EdDSA"})
}

// attackEdRaw returns the raw Ed25519 public key bytes for k.
func attackEdRaw(t *testing.T, k crypto.PublicKey) []byte {
	t.Helper()
	pub, ok := k.(*ed25519.PublicKey)
	if !ok {
		t.Fatalf("key type = %T, want *ed25519.PublicKey", k)
	}
	b := pub.Bytes()
	return append([]byte(nil), b[:]...)
}

// attackECRaw returns the uncompressed P-256 point for k.
func attackECRaw(t *testing.T, k crypto.PublicKey) []byte {
	t.Helper()
	pub, ok := k.(*ecdsa.PublicKey)
	if !ok {
		t.Fatalf("key type = %T, want *ecdsa.PublicKey", k)
	}
	field := pub.Curve().Params().BitSize / 8
	out := make([]byte, 0, 1+2*field)
	out = append(out, 0x04)
	xb := make([]byte, field)
	pub.X().FillBytes(xb)
	out = append(out, xb...)
	yb := make([]byte, field)
	pub.Y().FillBytes(yb)
	out = append(out, yb...)
	return out
}

// attackSecpRaw returns the uncompressed secp256k1 point for k.
func attackSecpRaw(t *testing.T, k crypto.PublicKey) []byte {
	t.Helper()
	pub, ok := k.(*secp256k1.PublicKey)
	if !ok {
		t.Fatalf("key type = %T, want *secp256k1.PublicKey", k)
	}
	return append([]byte(nil), pub.BytesUncompressed()...)
}
