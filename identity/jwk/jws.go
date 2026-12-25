package jwkutil

import (
	"crypto"
	"crypto/elliptic"
	"encoding/asn1"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"strings"
	"time"

	stdecdsa "crypto/ecdsa"
	stded25519 "crypto/ed25519"
	stdrsa "crypto/rsa"

	"github.com/bperin/trust/crypto/ecdsa"
	"github.com/bperin/trust/crypto/ed25519"
	"github.com/bperin/trust/crypto/rsa"
	"github.com/bperin/trust/signature"
	"github.com/lestrrat-go/jwx/v3/jwa"
	"github.com/lestrrat-go/jwx/v3/jws"
)

// Sentinel errors returned by Sign, Verify, and VerifyWithJWK. Check them
// with errors.Is. The JWK sentinels ErrAlgNone, ErrAlgMismatch, and
// ErrAlgRequired are shared with the key serialization in this package.
var (
	// ErrMalformedJWS is returned when the compact serialization is not
	// exactly three dot-separated segments.
	ErrMalformedJWS = errors.New("jwkutil: malformed JWS compact serialization")
	// ErrInvalidSegment is returned when a segment is not canonical
	// unpadded base64url: padding characters, characters outside the
	// base64url alphabet, or non-canonical trailing bits are rejected.
	ErrInvalidSegment = errors.New("jwkutil: segment is not canonical base64url")
	// ErrCritUnsupported is returned when the protected header carries a
	// "crit" member. No extensions are implemented, so every crit header is
	// refused per [RFC 7515] §4.1.11.
	ErrCritUnsupported = errors.New("jwkutil: crit header is not supported")
	// ErrUnsupportedAlg is returned when the JWS "alg" value is not one of
	// the asymmetric algorithms this package implements, or the key type is
	// not a trust key.
	ErrUnsupportedAlg = errors.New("jwkutil: unsupported JWS algorithm")
	// ErrInvalidSignature is returned when the signature does not verify.
	ErrInvalidSignature = errors.New("jwkutil: invalid JWS signature")
	// ErrExpired is returned when the payload carries an "exp" claim that
	// has passed.
	ErrExpired = errors.New("jwkutil: token is expired")
	// ErrNotYetValid is returned when the payload carries an "nbf" or "iat"
	// claim in the future.
	ErrNotYetValid = errors.New("jwkutil: token not yet valid")
	// ErrIssuerMismatch is returned when the payload "iss" claim does not
	// match the expected issuer.
	ErrIssuerMismatch = errors.New("jwkutil: issuer mismatch")
	// ErrAudienceMismatch is returned when the payload "aud" claim does not
	// contain any expected audience.
	ErrAudienceMismatch = errors.New("jwkutil: audience mismatch")
	// ErrInvalidClaims is returned when claims validation is requested but
	// the payload is not a JSON object, or a time claim is not a number.
	ErrInvalidClaims = errors.New("jwkutil: payload is not a JSON claims object")
)

// SignOptions configures [Sign].
type SignOptions struct {
	// Algorithm is the JWS "alg" value. Required. It must match the key
	// type; the algorithm is never taken from the payload or headers.
	Algorithm string
	// Headers are additional protected header members, such as "kid" or
	// "typ". The "alg" and "crit" members may not be set here.
	Headers map[string]any
}

// VerifyOptions configures claim validation in [Verify]. Algorithm pins the
// expected "alg" value independently of the key; ExpectedIssuer and
// ExpectedAudience activate "iss" and "aud" checks. Time claims "exp",
// "nbf", and "iat" are validated whenever present in a JSON payload,
// regardless of the zero-value options.
type VerifyOptions struct {
	// Algorithm optionally pins the expected JWS "alg" value in addition to
	// the algorithm required by the key type.
	Algorithm string
	// ExpectedIssuer, when non-empty, requires the payload "iss" claim to
	// equal it exactly.
	ExpectedIssuer string
	// ExpectedAudience, when non-empty, requires the payload "aud" claim to
	// contain at least one of the values.
	ExpectedAudience []string
}

// ecdsaASN1 is the DER SEQUENCE of the signature integers used by
// [encoding/asn1] and the crypto/ecdsa wrapper.
type ecdsaASN1 struct {
	R, S *big.Int
}

// Sign implements [RFC 7515] §5.1 — it produces a JWS in compact
// serialization over payload using key. The protected header is built from
// opts; the signing input is BASE64URL(header) || '.' || BASE64URL(payload)
// and the signature is computed with the trust primitive matching the key.
// The algorithm must match the key type: an Ed25519 key signs EdDSA, a
// secp256k1 key signs ES256K, and so on. "alg":"none" and symmetric
// algorithms are refused.
//
// EdDSA, ES256, ES384, PS256/384/512, and RS256/384/512 delegate to
// [github.com/lestrrat-go/jwx/v3/jws]. secp256k1 (ES256K) is isolated
// behind the existing signature.Sign path because jwx registers
// secp256k1 only under the jwx_es256k build tag (see the package-level
// secp256k1 gap documentation in jwk.go). ML-DSA-44/65/87 are isolated
// behind the same signature.Sign path because jwx has no ML-DSA support.
func Sign(payload []byte, key crypto.PrivateKey, opts SignOptions) (string, error) {
	if opts.Algorithm == "" {
		return "", fmt.Errorf("jws sign: %w", ErrAlgRequired)
	}
	if opts.Algorithm == "none" {
		return "", fmt.Errorf("jws sign: %w", ErrAlgNone)
	}
	for name := range opts.Headers {
		if name == "alg" || name == "crit" {
			return "", fmt.Errorf("jws sign: header %q is controlled by the signer: %w", name, ErrInvalidMember)
		}
	}

	// secp256k1 (ES256K): route to the existing hand-rolled path. jwx
	// registers secp256k1 only under the jwx_es256k build tag; relying
	// on a build tag is fragile. The existing signature.Sign path uses
	// the same decred/dcrd library jwx would use behind the tag.
	if opts.Algorithm == "ES256K" {
		return signWithSignature(payload, key, opts, signature.AlgorithmES256K)
	}

	// Validate that the algorithm is one of the asymmetric algorithms
	// this package supports. Symmetric algorithms (HS256, etc.) and
	// unknown strings are rejected before any key work.
	if _, ok := signature.AlgorithmForJOSE(opts.Algorithm); !ok {
		return "", fmt.Errorf("jws sign: %w: %q", ErrUnsupportedAlg, opts.Algorithm)
	}

	// Validate the algorithm against the key type before delegating to
	// jwx. jwx does not enforce the curve-alg binding (P-384 with ES256
	// succeeds in jwx) or the PSS/PKCS1 binding, and its error messages
	// do not wrap signature.ErrAlgMismatch. The trust security rule is
	// stricter: the algorithm must match the key type exactly.
	keyAlg, err := signature.AlgorithmForPrivateKey(key)
	if err != nil {
		// If the key is actually a public key (e.g. the caller passed
		// a public key to Sign), produce ErrAlgMismatch rather than
		// the generic ErrUnsupportedAlgorithm.
		if pubAlg, pubErr := signature.AlgorithmForPublicKey(key); pubErr == nil {
			return "", fmt.Errorf("jws sign: %w", &signature.ErrAlgMismatch{
				Got:      pubAlg,
				Expected: keyAlg,
			})
		}
		return "", fmt.Errorf("jws sign: %w", err)
	}
	if keyAlg.JOSE() != opts.Algorithm {
		// The caller's algorithm does not match the key type. Resolve
		// the caller's alg to an Algorithm for the error; if it is not
		// a known JOSE algorithm, use 0 (unregistered).
		gotAlg, _ := signature.AlgorithmForJOSE(opts.Algorithm)
		return "", fmt.Errorf("jws sign: %w", &signature.ErrAlgMismatch{
			Got:      gotAlg,
			Expected: keyAlg,
		})
	}

	// ML-DSA-44/65/87: jwx has no ML-DSA signer, so sign the compact
	// signing input directly through the trust signature package.
	if isMLDSAAlg(keyAlg) {
		return signWithSignature(payload, key, opts, keyAlg)
	}

	// All other algorithms: delegate to jwx/v3/jws.
	alg, err := jwa.KeyAlgorithmFrom(opts.Algorithm)
	if err != nil {
		return "", fmt.Errorf("jws sign: %w: %q", ErrUnsupportedAlg, opts.Algorithm)
	}

	// jwx expects stdlib key types, not trust's concrete wrappers.
	// Convert the trust private key to the stdlib raw key that jwx's
	// keyconv can consume.
	rawKey, err := toStdlibPrivateKey(key, opts.Algorithm)
	if err != nil {
		return "", fmt.Errorf("jws sign: %w", err)
	}

	// Build protected headers for jwx if the caller supplied extras.
	var signOpts []jws.SignOption
	if len(opts.Headers) > 0 {
		hdrs := jws.NewHeaders()
		for name, value := range opts.Headers {
			if err := hdrs.Set(name, value); err != nil {
				return "", fmt.Errorf("jws sign: set header %q: %w", name, err)
			}
		}
		signOpts = append(signOpts, jws.WithKey(alg, rawKey, jws.WithProtectedHeaders(hdrs)))
	} else {
		signOpts = append(signOpts, jws.WithKey(alg, rawKey))
	}

	token, err := jws.Sign(payload, signOpts...)
	if err != nil {
		return "", fmt.Errorf("jws sign: %w", err)
	}
	return normalizeSignedToken(string(token), keyAlg)
}

// signWithSignature builds a compact JWS and signs it through signature.Sign.
func signWithSignature(payload []byte, key crypto.PrivateKey, opts SignOptions, alg signature.Algorithm) (string, error) {
	header := make(map[string]any, len(opts.Headers)+1)
	header["alg"] = opts.Algorithm
	for name, value := range opts.Headers {
		header[name] = value
	}
	headerJSON, err := json.Marshal(header)
	if err != nil {
		return "", fmt.Errorf("jws sign: marshal header: %w", err)
	}
	encHeader := base64.RawURLEncoding.EncodeToString(headerJSON)
	encPayload := base64.RawURLEncoding.EncodeToString(payload)
	signingInput := encHeader + "." + encPayload

	// The trust signature package returns the JWS wire form directly for
	// both ES256K (fixed-width R || S) and ML-DSA (FIPS 204 signature).
	sig, err := signature.Sign(alg, key, []byte(signingInput))
	if err != nil {
		return "", fmt.Errorf("jws sign: %w", err)
	}
	if len(sig) == 0 {
		return "", fmt.Errorf("jws sign: %w: empty signature", ErrInvalidSignature)
	}
	return signingInput + "." + base64.RawURLEncoding.EncodeToString(sig), nil
}

// isMLDSAAlg reports whether alg is one of the ML-DSA parameter sets.
func isMLDSAAlg(alg signature.Algorithm) bool {
	switch alg {
	case signature.AlgorithmMLDSA44, signature.AlgorithmMLDSA65, signature.AlgorithmMLDSA87:
		return true
	default:
		return false
	}
}

// toStdlibPrivateKey converts a trust concrete private key to the stdlib
// raw key type that jwx's keyconv functions can consume. This mirrors the
// conversion in jwk.go's marshalViaJWX path.
func toStdlibPrivateKey(key crypto.PrivateKey, alg string) (any, error) {
	switch k := key.(type) {
	case *ed25519.PrivateKey:
		return k.StdKey(), nil
	case *ecdsa.PrivateKey:
		return k.StdKey(), nil
	case *rsa.PSSPrivateKey:
		return k.StdKey(), nil
	case *rsa.PKCS1PrivateKey:
		return k.StdKey(), nil
	default:
		return nil, fmt.Errorf("%w: key type %T", ErrUnsupportedAlg, key)
	}
}

// toStdlibPublicKey converts a trust concrete public key to the stdlib
// raw key type that jwx's keyconv functions can consume.
func toStdlibPublicKey(key crypto.PublicKey) (any, error) {
	switch k := key.(type) {
	case *ed25519.PublicKey:
		b := k.Bytes()
		return stded25519.PublicKey(append([]byte(nil), b[:]...)), nil
	case *ecdsa.PublicKey:
		return &stdecdsa.PublicKey{
			Curve: k.Curve(),
			X:     k.X(),
			Y:     k.Y(),
		}, nil
	case *rsa.PSSPublicKey:
		return &stdrsa.PublicKey{N: k.N(), E: k.E()}, nil
	case *rsa.PKCS1PublicKey:
		return &stdrsa.PublicKey{N: k.N(), E: k.E()}, nil
	default:
		return nil, fmt.Errorf("%w: key type %T", ErrUnsupportedAlg, key)
	}
}

// ecdsaSize returns the coordinate size in bytes for an ECDSA
// algorithm, or 0 if the algorithm is not ECDSA. secp256k1 is excluded
// because the trust secp256k1 signer already returns fixed-width R||S,
// not DER — no conversion is needed.
func ecdsaSize(alg signature.Algorithm) int {
	switch alg {
	case signature.AlgorithmES256:
		return 32
	case signature.AlgorithmES384:
		return 48
	default:
		return 0
	}
}

// ecdsaOrder returns the ECDSA group order for alg, or nil.
func ecdsaOrder(alg signature.Algorithm) *big.Int {
	switch alg {
	case signature.AlgorithmES256:
		return elliptic.P256().Params().N
	case signature.AlgorithmES384:
		return elliptic.P384().Params().N
	default:
		return nil
	}
}

// hasHighS reports whether a fixed-width R||S signature is high-S.
func hasHighS(alg signature.Algorithm, sig []byte) bool {
	size := ecdsaSize(alg)
	order := ecdsaOrder(alg)
	if size == 0 || order == nil || len(sig) != 2*size {
		return false
	}
	s := new(big.Int).SetBytes(sig[size:])
	return s.Cmp(new(big.Int).Rsh(order, 1)) > 0
}

// normalizeFixedLowS rewrites a fixed-width R||S signature to low-S.
func normalizeFixedLowS(alg signature.Algorithm, sig []byte) ([]byte, error) {
	size := ecdsaSize(alg)
	order := ecdsaOrder(alg)
	if size == 0 || order == nil {
		return sig, nil
	}
	if len(sig) != 2*size {
		return nil, fmt.Errorf("ECDSA signature length: got %d bytes, want %d", len(sig), 2*size)
	}
	s := new(big.Int).SetBytes(sig[size:])
	if s.Cmp(new(big.Int).Rsh(order, 1)) <= 0 {
		return sig, nil
	}
	out := append([]byte(nil), sig...)
	new(big.Int).Sub(order, s).FillBytes(out[size:])
	return out, nil
}

// normalizeSignedToken rewrites an ES256/ES384 compact JWS to low-S.
func normalizeSignedToken(token string, alg signature.Algorithm) (string, error) {
	if ecdsaSize(alg) == 0 {
		return token, nil
	}
	dot := strings.LastIndexByte(token, '.')
	if dot < 0 {
		return "", fmt.Errorf("%w: missing signature segment", ErrMalformedJWS)
	}
	sig, err := base64.RawURLEncoding.DecodeString(token[dot+1:])
	if err != nil {
		return "", fmt.Errorf("%w: %v", ErrInvalidSegment, err)
	}
	normalized, err := normalizeFixedLowS(alg, sig)
	if err != nil {
		return "", fmt.Errorf("%w: %v", ErrInvalidSignature, err)
	}
	return token[:dot+1] + base64.RawURLEncoding.EncodeToString(normalized), nil
}

// derToFixed converts a DER-encoded ECDSA signature to the JOSE fixed-width
// R || S form required by [RFC 7518] §3.4.
func derToFixed(der []byte, size int) ([]byte, error) {
	var sig ecdsaASN1
	rest, err := asn1.Unmarshal(der, &sig)
	if err != nil || len(rest) != 0 {
		return nil, fmt.Errorf("decode ECDSA signature: %w", ErrInvalidSignature)
	}
	out := make([]byte, 2*size)
	sig.R.FillBytes(out[:size])
	sig.S.FillBytes(out[size:])
	return out, nil
}

// fixedToDer converts a JOSE fixed-width R || S signature to the DER form
// consumed by the crypto/ecdsa wrapper.
func fixedToDer(fixed []byte, size int) ([]byte, error) {
	if len(fixed) != 2*size {
		return nil, fmt.Errorf("ECDSA signature length: got %d bytes, want %d", len(fixed), 2*size)
	}
	return asn1.Marshal(ecdsaASN1{
		R: new(big.Int).SetBytes(fixed[:size]),
		S: new(big.Int).SetBytes(fixed[size:]),
	})
}

// parsedJWS is the decoded compact serialization.
type parsedJWS struct {
	header       map[string]any
	alg          string
	payload      []byte
	signature    []byte
	signingInput string
}

// parseCompact splits a compact serialization into its segments,
// requiring canonical unpadded base64url, and decodes the protected
// header with duplicate-member rejection. Tokens carrying "crit" or
// "alg":"none" are refused.
func parseCompact(token string) (*parsedJWS, error) {
	if strings.Count(token, ".") != 2 {
		return nil, fmt.Errorf("%w: got %d dots, want 2", ErrMalformedJWS, strings.Count(token, "."))
	}
	dot1 := strings.IndexByte(token, '.')
	dot2 := strings.LastIndexByte(token, '.')

	headerJSON, err := decodeSegment(token[:dot1])
	if err != nil {
		return nil, err
	}
	payload, err := decodeSegment(token[dot1+1 : dot2])
	if err != nil {
		return nil, err
	}
	signature, err := decodeSegment(token[dot2+1:])
	if err != nil {
		return nil, err
	}

	if err := checkDuplicateMembers(headerJSON); err != nil {
		return nil, err
	}
	var header map[string]any
	if err := json.Unmarshal(headerJSON, &header); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrInvalidMember, err)
	}
	if _, ok := header["crit"]; ok {
		return nil, fmt.Errorf("%w: no extensions are implemented", ErrCritUnsupported)
	}
	rawAlg, ok := header["alg"]
	if !ok {
		return nil, fmt.Errorf("%w: alg", ErrMissingMember)
	}
	alg, ok := rawAlg.(string)
	if !ok {
		return nil, fmt.Errorf("%w: alg is not a string", ErrInvalidMember)
	}
	if alg == "none" {
		return nil, ErrAlgNone
	}

	return &parsedJWS{
		header:       header,
		alg:          alg,
		payload:      payload,
		signature:    signature,
		signingInput: token[:dot2],
	}, nil
}

// decodeSegment decodes canonical unpadded base64url. A segment that is not
// exactly reproduced by re-encoding — padding, foreign alphabet characters,
// or non-canonical trailing bits — is rejected.
func decodeSegment(segment string) ([]byte, error) {
	decoded, err := base64.RawURLEncoding.DecodeString(segment)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrInvalidSegment, err)
	}
	if base64.RawURLEncoding.EncodeToString(decoded) != segment {
		return nil, fmt.Errorf("%w: non-canonical encoding", ErrInvalidSegment)
	}
	return decoded, nil
}

// VerifySignature verifies the compact serialization of token against
// key and returns the payload without interpreting JWT claims ([RFC
// 7515] §5.2). The header "alg" must match the key type and may be
// pinned again by opts.Algorithm. Callers that need claim validation
// use [Verify]; callers that own claim semantics validate them
// themselves.
func VerifySignature(token string, key crypto.PublicKey, opts VerifyOptions) ([]byte, error) {
	parsed, err := parseCompact(token)
	if err != nil {
		return nil, fmt.Errorf("jws verify: %w", err)
	}
	if key == nil {
		return nil, fmt.Errorf("jws verify: key is nil: %w", ErrUnsupportedAlg)
	}
	requiredAlg, err := signature.AlgorithmForPublicKey(key)
	if err != nil {
		return nil, fmt.Errorf("jws verify: %w: key type %T", ErrUnsupportedAlg, key)
	}
	required := requiredAlg.JOSE()
	if parsed.alg != required {
		return nil, fmt.Errorf("jws verify: %w: token alg %q, key requires %q", ErrAlgMismatch, parsed.alg, required)
	}
	if opts.Algorithm != "" && parsed.alg != opts.Algorithm {
		return nil, fmt.Errorf("jws verify: %w: token alg %q, caller pinned %q", ErrAlgMismatch, parsed.alg, opts.Algorithm)
	}

	// ES256K and ML-DSA are verified through trust's signature package
	// because jwx has no registered signer for them. Both consume the
	// JWS signature segment directly (ES256K fixed-width R || S; ML-DSA
	// FIPS 204 signature), so no DER conversion is needed.
	if requiredAlg == signature.AlgorithmES256K || isMLDSAAlg(requiredAlg) {
		valid, err := signature.Verify(requiredAlg, key, parsed.signature, []byte(parsed.signingInput))
		if err != nil {
			return nil, fmt.Errorf("jws verify: %w", err)
		}
		if !valid {
			return nil, ErrInvalidSignature
		}
		return parsed.payload, nil
	}

	// Reject high-S ES256/ES384 signatures as malleable per [EIP-2].
	if hasHighS(requiredAlg, parsed.signature) {
		return nil, fmt.Errorf("jws verify: %w: high-S ECDSA signature", ErrInvalidSignature)
	}

	// All other algorithms: delegate signature verification to jwx/v3/jws.
	// jwx expects stdlib key types.
	rawKey, err := toStdlibPublicKey(key)
	if err != nil {
		return nil, fmt.Errorf("jws verify: %w", err)
	}
	alg, err := jwa.KeyAlgorithmFrom(parsed.alg)
	if err != nil {
		return nil, fmt.Errorf("jws verify: %w: %q", ErrUnsupportedAlg, parsed.alg)
	}
	payload, err := jws.Verify([]byte(token), jws.WithKey(alg, rawKey))
	if err != nil {
		return nil, fmt.Errorf("jws verify: %w", ErrInvalidSignature)
	}
	return payload, nil
}

// Verify verifies token against key like [VerifySignature], then
// validates payload claims: "exp", "nbf", and "iat" against the current
// time, and "iss"/"aud" when pinned in opts. Callers that own JWT claim
// semantics call [VerifySignature] directly.
func Verify(token string, key crypto.PublicKey, opts VerifyOptions) ([]byte, error) {
	payload, err := VerifySignature(token, key, opts)
	if err != nil {
		return nil, err
	}
	if err := checkClaims(payload, opts); err != nil {
		return nil, fmt.Errorf("jws verify: %w", err)
	}
	return payload, nil
}

// VerifyWithJWK loads the public key from a JSON-encoded [RFC 7517] JWK
// and delegates to [Verify].
func VerifyWithJWK(token string, jwk []byte, opts VerifyOptions) ([]byte, error) {
	key, err := PublicFromJWK(jwk)
	if err != nil {
		return nil, fmt.Errorf("jws verify with jwk: %w", err)
	}
	return Verify(token, key, opts)
}

// checkClaims validates payload claims per [RFC 7519] §4.1. Time claims
// are checked whenever present; issuer and audience are checked when
// pinned in opts. A payload that is not a JSON object fails only when
// issuer or audience checks were requested.
func checkClaims(payload []byte, opts VerifyOptions) error {
	var claims map[string]any
	if err := json.Unmarshal(payload, &claims); err != nil {
		if opts.ExpectedIssuer != "" || len(opts.ExpectedAudience) > 0 {
			return fmt.Errorf("%w: payload is not a JSON object", ErrInvalidClaims)
		}
		return nil
	}
	if claims == nil {
		if opts.ExpectedIssuer != "" || len(opts.ExpectedAudience) > 0 {
			return fmt.Errorf("%w: payload is null", ErrInvalidClaims)
		}
		return nil
	}

	now := time.Now().Unix()
	// Fixed order, not a map: a token can violate several time claims at
	// once (e.g. exp in the past and nbf in the future), and map iteration
	// randomization made the returned error nondeterministic. exp is
	// reported first.
	for _, claim := range []struct {
		name     string
		sentinel error
	}{
		{"exp", ErrExpired},
		{"nbf", ErrNotYetValid},
		{"iat", ErrNotYetValid},
	} {
		raw, ok := claims[claim.name]
		if !ok {
			continue
		}
		when, ok := raw.(float64)
		if !ok {
			return fmt.Errorf("%w: %s is not a number", ErrInvalidClaims, claim.name)
		}
		if claim.name == "exp" {
			if now >= int64(when) {
				return fmt.Errorf("%w: exp %d vs now %d", claim.sentinel, int64(when), now)
			}
		} else if now < int64(when) {
			return fmt.Errorf("%w: %s %d vs now %d", claim.sentinel, claim.name, int64(when), now)
		}
	}

	if opts.ExpectedIssuer != "" {
		iss, ok := claims["iss"].(string)
		if !ok || iss != opts.ExpectedIssuer {
			return fmt.Errorf("%w: got %v, want %q", ErrIssuerMismatch, claims["iss"], opts.ExpectedIssuer)
		}
	}
	if len(opts.ExpectedAudience) > 0 {
		if !audienceContains(claims["aud"], opts.ExpectedAudience) {
			return fmt.Errorf("%w: got %v, want one of %v", ErrAudienceMismatch, claims["aud"], opts.ExpectedAudience)
		}
	}
	return nil
}

// audienceContains reports whether the "aud" claim — a string or an array of
// strings — contains at least one expected audience per [RFC 7519] §4.1.3.
func audienceContains(raw any, expected []string) bool {
	var audiences []string
	switch aud := raw.(type) {
	case string:
		audiences = append(audiences, aud)
	case []any:
		for _, entry := range aud {
			s, ok := entry.(string)
			if !ok {
				return false
			}
			audiences = append(audiences, s)
		}
	default:
		return false
	}
	for _, want := range expected {
		for _, got := range audiences {
			if got == want {
				return true
			}
		}
	}
	return false
}
