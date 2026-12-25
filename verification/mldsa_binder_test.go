package verification

import (
	"errors"
	"slices"
	"testing"
	"time"

	"github.com/bperin/trust/crypto/mldsa"
	"github.com/bperin/trust/identity/did"
	"github.com/bperin/trust/signature"
)

// mldsaKey returns the public key for an ML-DSA parameter set.
func mldsaKey(t *testing.T, alg signature.Algorithm) *mldsa.PublicKey {
	t.Helper()
	_, pub := newKeyPair(t, alg)
	key, ok := pub.(*mldsa.PublicKey)
	if !ok {
		t.Fatalf("newKeyPair(%s) = %T, want *mldsa.PublicKey", alg.JOSE(), pub)
	}
	return key
}

// akpJWK returns the AKP JWK for an ML-DSA public key.
func akpJWK(t *testing.T, pub *mldsa.PublicKey) map[string]any {
	t.Helper()
	m := jwkFor(t, pub)
	if got, want := m["kty"], "AKP"; got != want {
		t.Fatalf("JWK kty = %v, want %v", got, want)
	}
	return m
}

// jwkForAlg returns the JWK for a generated key of alg.
func jwkForAlg(t *testing.T, alg signature.Algorithm) map[string]any {
	t.Helper()
	_, pub := newKeyPair(t, alg)
	return jwkFor(t, pub)
}

// setJWKMember returns a JWK mutation that sets key to value.
func setJWKMember(key string, value any) func(map[string]any) {
	return func(m map[string]any) { m[key] = value }
}

// deleteJWKMember returns a JWK mutation that removes key.
func deleteJWKMember(key string) func(map[string]any) {
	return func(m map[string]any) { delete(m, key) }
}

// assertMLDSABound checks a bound key is want and resolves to alg.
func assertMLDSABound(t *testing.T, got, want *mldsa.PublicKey, alg signature.Algorithm) {
	t.Helper()
	if !samePublicKey(got, want) {
		t.Errorf("bound ML-DSA key = %x, want %x", got.Bytes(), want.Bytes())
	}
	boundAlg, err := signature.AlgorithmForPublicKey(got)
	if err != nil {
		t.Fatalf("AlgorithmForPublicKey(*mldsa.PublicKey): error = %v, want nil", err)
	}
	if boundAlg != alg {
		t.Errorf("AlgorithmForPublicKey(*mldsa.PublicKey) = %s, want %s", boundAlg.JOSE(), alg.JOSE())
	}
}

// TestAlgorithmsForJWK_AKP resolves ML-DSA AKP alg declarations and rejects invalid ones.
func TestAlgorithmsForJWK_AKP(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name    string
		member  map[string]any
		want    []signature.Algorithm
		wantErr error
	}{
		{"ML-DSA-44", map[string]any{"kty": "AKP", "alg": "ML-DSA-44"}, []signature.Algorithm{signature.AlgorithmMLDSA44}, nil},
		{"ML-DSA-65", map[string]any{"kty": "AKP", "alg": "ML-DSA-65"}, []signature.Algorithm{signature.AlgorithmMLDSA65}, nil},
		{"ML-DSA-87", map[string]any{"kty": "AKP", "alg": "ML-DSA-87"}, []signature.Algorithm{signature.AlgorithmMLDSA87}, nil},
		{"missing alg", map[string]any{"kty": "AKP"}, nil, ErrKeyBinding},
		{"empty alg", map[string]any{"kty": "AKP", "alg": ""}, nil, ErrKeyBinding},
		{"non-string alg", map[string]any{"kty": "AKP", "alg": 65}, nil, ErrKeyBinding},
		{"unknown alg", map[string]any{"kty": "AKP", "alg": "ML-DSA-99"}, nil, ErrKeyBinding},
		{"ES256 alg", map[string]any{"kty": "AKP", "alg": "ES256"}, nil, ErrKeyBinding},
		{"EdDSA alg", map[string]any{"kty": "AKP", "alg": "EdDSA"}, nil, ErrKeyBinding},
		{"RS256 alg", map[string]any{"kty": "AKP", "alg": "RS256"}, nil, ErrKeyBinding},
	}
	for _, tt := range tests {
		tt := tt
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			got, err := algorithmsForJWK(tt.member)
			if tt.wantErr != nil {
				if got != nil {
					t.Errorf("algorithmsForJWK(%v) = %v, want nil", tt.member, got)
				}
				if !errors.Is(err, tt.wantErr) {
					t.Errorf("algorithmsForJWK(%v) error = %v, want errors.Is(_, %v)", tt.member, err, tt.wantErr)
				}
				return
			}
			if err != nil {
				t.Fatalf("algorithmsForJWK(%v) error = %v, want nil", tt.member, err)
			}
			if !slices.Equal(got, tt.want) {
				t.Errorf("algorithmsForJWK(%v) = %v, want %v", tt.member, got, tt.want)
			}
		})
	}
}

// TestKeyBinder_BindsMLDSAJWK binds ML-DSA AKP JWKs through the DID method path for every parameter set.
func TestKeyBinder_BindsMLDSAJWK(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name         string
		alg          signature.Algorithm
		declaredType string
		useMethodFor bool
	}{
		{"ML-DSA-44 methodFor", signature.AlgorithmMLDSA44, "", true},
		{"ML-DSA-65 methodFor", signature.AlgorithmMLDSA65, "", true},
		{"ML-DSA-87 methodFor", signature.AlgorithmMLDSA87, "", true},
		{"ML-DSA-44 JsonWebKey2020", signature.AlgorithmMLDSA44, "JsonWebKey2020", false},
		{"ML-DSA-65 JsonWebKey2020", signature.AlgorithmMLDSA65, "JsonWebKey2020", false},
		{"ML-DSA-87 JsonWebKey2020", signature.AlgorithmMLDSA87, "JsonWebKey2020", false},
		{"ML-DSA-65 bare JOSE type", signature.AlgorithmMLDSA65, "ML-DSA-65", false},
		{"ML-DSA-65 suite-form type", signature.AlgorithmMLDSA65, "ML-DSA-65VerificationKey2020", false},
		{"ML-DSA-44 COSE label type", signature.AlgorithmMLDSA44, "-48", false},
	}
	for _, tt := range tests {
		tt := tt
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			pub := mldsaKey(t, tt.alg)
			method := did.Method{ID: testLeafDID + "#k1", Type: tt.declaredType, Controller: testLeafDID, PublicKeyJWK: akpJWK(t, pub)}
			if tt.useMethodFor {
				method = methodFor(t, testLeafDID, "k1", pub)
				if got, want := method.Type, "JsonWebKey2020"; got != want {
					t.Errorf("methodFor Type = %q, want %q", got, want)
				}
			}
			if got, want := method.PublicKeyJWK["kty"], "AKP"; got != want {
				t.Errorf("method JWK kty = %v, want %v", got, want)
			}
			if got, want := method.PublicKeyJWK["alg"], tt.alg.JOSE(); got != want {
				t.Errorf("method JWK alg = %v, want %v", got, want)
			}
			got, err := bindTestMethod(t, method)
			if err != nil {
				t.Fatalf("Bind(%q, type %q): error = %v, want nil", method.ID, method.Type, err)
			}
			key, ok := got.(*mldsa.PublicKey)
			if !ok {
				t.Fatalf("Bind(%q, type %q) = %T, want *mldsa.PublicKey", method.ID, method.Type, got)
			}
			assertMLDSABound(t, key, pub, tt.alg)
		})
	}
}

// TestKeyBinder_RejectsMLDSAKeyBinding rejects ML-DSA alg, material, and parameter-set mismatches.
func TestKeyBinder_RejectsMLDSAKeyBinding(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name         string
		keyAlg       signature.Algorithm
		declaredType string
		mutate       func(map[string]any)
		wantErr      error
	}{
		{"ML-DSA-44 JWK with ML-DSA-65 material", signature.AlgorithmMLDSA65, "JsonWebKey2020", setJWKMember("alg", "ML-DSA-44"), ErrStructural},
		{"ML-DSA-87 JWK with ML-DSA-44 material", signature.AlgorithmMLDSA44, "JsonWebKey2020", setJWKMember("alg", "ML-DSA-87"), ErrStructural},
		{"ML-DSA-44 declaration with ML-DSA-65 JWK", signature.AlgorithmMLDSA65, "ML-DSA-44", nil, ErrKeyBinding},
		{"Ed25519 declaration with ML-DSA-65 JWK", signature.AlgorithmMLDSA65, "Ed25519VerificationKey2020", nil, ErrKeyBinding},
		{"ML-DSA-65 declaration with Ed25519 JWK", signature.AlgorithmEdDSA, "ML-DSA-65", nil, ErrKeyBinding},
		{"AKP JWK without alg", signature.AlgorithmMLDSA65, "JsonWebKey2020", deleteJWKMember("alg"), ErrKeyBinding},
		{"AKP JWK with unknown alg", signature.AlgorithmMLDSA65, "JsonWebKey2020", setJWKMember("alg", "ML-DSA-99"), ErrKeyBinding},
		{"AKP JWK with EdDSA alg", signature.AlgorithmMLDSA65, "JsonWebKey2020", setJWKMember("alg", "EdDSA"), ErrKeyBinding},
		{"AKP JWK with ES256 alg", signature.AlgorithmMLDSA65, "JsonWebKey2020", setJWKMember("alg", "ES256"), ErrKeyBinding},
		{"AKP JWK missing pub", signature.AlgorithmMLDSA65, "JsonWebKey2020", deleteJWKMember("pub"), ErrStructural},
		{"AKP JWK truncated pub", signature.AlgorithmMLDSA65, "JsonWebKey2020", setJWKMember("pub", "AAAA"), ErrStructural},
		{"AKP JWK with priv member", signature.AlgorithmMLDSA65, "JsonWebKey2020", setJWKMember("priv", "AAAA"), ErrStructural},
		{"AKP JWK with d member", signature.AlgorithmMLDSA65, "JsonWebKey2020", setJWKMember("d", "AAAA"), ErrStructural},
	}
	for _, tt := range tests {
		tt := tt
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			member := jwkForAlg(t, tt.keyAlg)
			if tt.mutate != nil {
				tt.mutate(member)
			}
			m := did.Method{ID: testLeafDID + "#k1", Type: tt.declaredType, Controller: testLeafDID, PublicKeyJWK: member}
			got, err := bindTestMethod(t, m)
			if err == nil {
				t.Fatalf("Bind(%q, type %q) = %T, want error errors.Is(_, %v)", m.ID, m.Type, got, tt.wantErr)
			}
			if !errors.Is(err, tt.wantErr) {
				t.Errorf("Bind(%q, type %q) error = %v, want errors.Is(_, %v)", m.ID, m.Type, err, tt.wantErr)
			}
		})
	}
}

// TestMLDSAEngineKeyBinding rejects an ML-DSA chain whose DID binding or parameter set differs from the signed proof.
func TestMLDSAEngineKeyBinding(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name         string
		docID        string
		keyID        string
		keyAlg       signature.Algorithm
		declaredType string
		mutate       func(map[string]any)
		wantCheck    CheckID
		wantHop      int
	}{
		{"leaf DID key differs", testLeafDID, "att-key", signature.AlgorithmMLDSA65, "JsonWebKey2020", nil, CheckKeyBinding, -1},
		{"mid DID key differs", testMidDID, "mid-key", signature.AlgorithmMLDSA65, "JsonWebKey2020", nil, CheckChainLink, 0},
		{"root DID key differs", testRootDID, "root-key", signature.AlgorithmMLDSA65, "JsonWebKey2020", nil, CheckChainLink, 1},
		{"leaf DID declares ML-DSA-44 for an ML-DSA-65 key", testLeafDID, "att-key", signature.AlgorithmMLDSA65, "ML-DSA-44", nil, CheckKeyBinding, -1},
		{"leaf DID ML-DSA-44 JWK carries ML-DSA-65 material", testLeafDID, "att-key", signature.AlgorithmMLDSA65, "JsonWebKey2020", setJWKMember("alg", "ML-DSA-44"), CheckKeyBinding, -1},
	}
	for _, tt := range tests {
		tt := tt
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			f := buildFixtureAlg(t, signature.AlgorithmMLDSA65)
			member := akpJWK(t, mldsaKey(t, tt.keyAlg))
			if tt.mutate != nil {
				tt.mutate(member)
			}
			f.resolver.docs[tt.docID] = &did.Document{
				ID: tt.docID,
				VerificationMethod: []did.Method{{
					ID:           tt.docID + "#" + tt.keyID,
					Type:         tt.declaredType,
					Controller:   tt.docID,
					PublicKeyJWK: member,
				}},
			}
			in := f.inputs()
			in.KeyVersions = []KeyVersion{{Version: 1, BoundAt: f.now.Add(-time.Hour)}}
			res, err := NewEngine(WithRequireIdentity()).Verify(in)
			if err != nil {
				t.Fatalf("Verify: got error %v, want nil", err)
			}
			attackAssertFailure(t, res, tt.wantCheck, ErrKeyBinding, tt.wantHop)
		})
	}
}
