package jwkutil_test

import (
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"reflect"
	"sort"
	"testing"

	"github.com/bperin/trust/crypto/mldsa"
	jwkutil "github.com/bperin/trust/identity/jwk"
)

// akpCase pairs an ML-DSA parameter set with its RFC 9964 alg and public key size.
type akpCase struct {
	name    string
	alg     string
	params  mldsa.ParameterSet
	pubSize int
	newPriv func([]byte) (*mldsa.PrivateKey, error)
	zeroPub string
}

// akpCases returns every ML-DSA parameter set supported as AKP.
func akpCases() []akpCase {
	return []akpCase{
		{"ML-DSA-44", "ML-DSA-44", mldsa.ParameterSet44, 1312, mldsa.NewPrivateKey44, akpRFC9964Pub44},
		{"ML-DSA-65", "ML-DSA-65", mldsa.ParameterSet65, 1952, mldsa.NewPrivateKey65, akpRFC9964Pub65},
		{"ML-DSA-87", "ML-DSA-87", mldsa.ParameterSet87, 2592, mldsa.NewPrivateKey87, akpRFC9964Pub87},
	}
}

// akpSeed returns a deterministic 32-byte seed filled with fill.
func akpSeed(fill byte) []byte {
	seed := make([]byte, mldsa.SeedSize)
	for i := range seed {
		seed[i] = fill
	}
	return seed
}

// akpB64 encodes bytes as base64url without padding.
func akpB64(b []byte) string {
	return base64.RawURLEncoding.EncodeToString(b)
}

// akpMustPriv derives a private key for tc from seed.
func akpMustPriv(t *testing.T, tc akpCase, seed []byte) *mldsa.PrivateKey {
	t.Helper()
	priv, err := tc.newPriv(seed)
	if err != nil {
		t.Fatalf("%s newPriv: %v", tc.name, err)
	}
	return priv
}

// akpKeys returns the sorted member names of a JWK map.
func akpKeys(m map[string]any) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}

// akpEqualBytes compares two byte slices in constant time.
func akpEqualBytes(a, b []byte) bool {
	return len(a) == len(b) && subtle.ConstantTimeCompare(a, b) == 1
}

// TestAKPRFC9964ZeroSeedVectors checks the all-zeros seed keys from RFC 9964 Appendix A.1.
func TestAKPRFC9964ZeroSeedVectors(t *testing.T) {
	for _, tc := range akpCases() {
		t.Run(tc.name, func(t *testing.T) {
			seed := make([]byte, mldsa.SeedSize)
			priv := akpMustPriv(t, tc, seed)
			if got := akpB64(priv.Public().Bytes()); got != tc.zeroPub {
				t.Errorf("derived pub: got %s, want %s", got, tc.zeroPub)
			}

			pubJWK := map[string]any{"kty": "AKP", "alg": tc.alg, "pub": tc.zeroPub}
			gotPub, err := jwkutil.Unmarshal(pubJWK)
			if err != nil {
				t.Fatalf("Unmarshal: %v", err)
			}
			pub, ok := gotPub.(*mldsa.PublicKey)
			if !ok {
				t.Fatalf("Unmarshal: got %T, want *mldsa.PublicKey", gotPub)
			}
			if !pub.Equal(priv.Public()) {
				t.Errorf("Unmarshal pub: got %x, want %x", pub.Bytes(), priv.Public().Bytes())
			}

			privJWK := map[string]any{"kty": "AKP", "alg": tc.alg, "pub": tc.zeroPub, "priv": akpB64(seed)}
			gotPriv, err := jwkutil.UnmarshalPrivate(privJWK)
			if err != nil {
				t.Fatalf("UnmarshalPrivate: %v", err)
			}
			privGot, ok := gotPriv.(*mldsa.PrivateKey)
			if !ok {
				t.Fatalf("UnmarshalPrivate: got %T, want *mldsa.PrivateKey", gotPriv)
			}
			if !privGot.Equal(priv) {
				t.Errorf("UnmarshalPrivate: derived key differs from %s key for the all-zero seed", tc.name)
			}

			out, err := jwkutil.MarshalPrivate(priv)
			if err != nil {
				t.Fatalf("MarshalPrivate: %v", err)
			}
			if got := out["pub"]; got != tc.zeroPub {
				t.Errorf("MarshalPrivate pub: got %v, want %s", got, tc.zeroPub)
			}
			if got := out["priv"]; got != akpB64(seed) {
				t.Errorf("MarshalPrivate priv: got %v, want %s", got, akpB64(seed))
			}
		})
	}
}

// TestAKPRoundTrip checks public and private AKP marshal/unmarshal, including JSON entrypoints.
func TestAKPRoundTrip(t *testing.T) {
	for i, tc := range akpCases() {
		t.Run(tc.name, func(t *testing.T) {
			priv := akpMustPriv(t, tc, akpSeed(byte(0x30+i)))
			pub := priv.Public()
			wantPub := akpB64(pub.Bytes())
			wantSeed := akpB64(priv.Bytes())
			if len(pub.Bytes()) != tc.pubSize {
				t.Fatalf("pub size: got %d, want %d", len(pub.Bytes()), tc.pubSize)
			}

			pubJWK, err := jwkutil.Marshal(pub)
			if err != nil {
				t.Fatalf("Marshal: %v", err)
			}
			if got, want := akpKeys(pubJWK), []string{"alg", "kty", "pub"}; !reflect.DeepEqual(got, want) {
				t.Errorf("Marshal members: got %v, want %v", got, want)
			}
			if got, want := pubJWK["kty"], "AKP"; got != want {
				t.Errorf("Marshal kty: got %v, want %v", got, want)
			}
			if got, want := pubJWK["alg"], tc.alg; got != want {
				t.Errorf("Marshal alg: got %v, want %v", got, want)
			}
			gotPubRaw, err := base64.RawURLEncoding.DecodeString(pubJWK["pub"].(string))
			if err != nil {
				t.Fatalf("Marshal pub base64url: %v", err)
			}
			if !akpEqualBytes(gotPubRaw, pub.Bytes()) {
				t.Errorf("Marshal pub bytes: got %x, want %x", gotPubRaw, pub.Bytes())
			}
			if _, hasPriv := pubJWK["priv"]; hasPriv {
				t.Error("Marshal public JWK: got priv member, want none")
			}

			gotPub, err := jwkutil.Unmarshal(pubJWK)
			if err != nil {
				t.Fatalf("Unmarshal: %v", err)
			}
			if got, ok := gotPub.(*mldsa.PublicKey); !ok {
				t.Fatalf("Unmarshal: got %T, want *mldsa.PublicKey", gotPub)
			} else if !got.Equal(pub) {
				t.Errorf("Unmarshal: got %x, want %x", got.Bytes(), pub.Bytes())
			}

			pubDER, err := jwkutil.ToJWK(pub)
			if err != nil {
				t.Fatalf("ToJWK: %v", err)
			}
			wantPubJSON := `{"alg":"` + tc.alg + `","kty":"AKP","pub":"` + wantPub + `"}`
			if got := string(pubDER); got != wantPubJSON {
				t.Errorf("ToJWK: got %s, want %s", got, wantPubJSON)
			}
			gotPubJSON, err := jwkutil.PublicFromJWK(pubDER)
			if err != nil {
				t.Fatalf("PublicFromJWK: %v", err)
			}
			if got, ok := gotPubJSON.(*mldsa.PublicKey); !ok {
				t.Fatalf("PublicFromJWK: got %T, want *mldsa.PublicKey", gotPubJSON)
			} else if !got.Equal(pub) {
				t.Errorf("PublicFromJWK: got %x, want %x", got.Bytes(), pub.Bytes())
			}

			privJWK, err := jwkutil.MarshalPrivate(priv)
			if err != nil {
				t.Fatalf("MarshalPrivate: %v", err)
			}
			if got, want := akpKeys(privJWK), []string{"alg", "kty", "priv", "pub"}; !reflect.DeepEqual(got, want) {
				t.Errorf("MarshalPrivate members: got %v, want %v", got, want)
			}
			if _, hasD := privJWK["d"]; hasD {
				t.Error("MarshalPrivate: got d member, want priv only")
			}
			gotSeedRaw, err := base64.RawURLEncoding.DecodeString(privJWK["priv"].(string))
			if err != nil {
				t.Fatalf("MarshalPrivate priv base64url: %v", err)
			}
			if len(gotSeedRaw) != mldsa.SeedSize {
				t.Errorf("MarshalPrivate seed length: got %d, want %d", len(gotSeedRaw), mldsa.SeedSize)
			}
			if !akpEqualBytes(gotSeedRaw, priv.Bytes()) {
				t.Error("MarshalPrivate priv seed: got != want")
			}
			if got, want := privJWK["pub"], wantPub; got != want {
				t.Errorf("MarshalPrivate pub: got %v, want %v", got, want)
			}
			if got, want := privJWK["priv"], wantSeed; got != want {
				t.Errorf("MarshalPrivate priv: got %v, want %v", got, want)
			}

			gotPriv, err := jwkutil.UnmarshalPrivate(privJWK)
			if err != nil {
				t.Fatalf("UnmarshalPrivate: %v", err)
			}
			gotPrivKey, ok := gotPriv.(*mldsa.PrivateKey)
			if !ok {
				t.Fatalf("UnmarshalPrivate: got %T, want *mldsa.PrivateKey", gotPriv)
			}
			if !gotPrivKey.Equal(priv) {
				t.Errorf("UnmarshalPrivate: got != want (%s)", tc.name)
			}
			if got, want := gotPrivKey.ParameterSet(), tc.params; got != want {
				t.Errorf("UnmarshalPrivate parameter set: got %d, want %d", got, want)
			}
			if !gotPrivKey.Public().Equal(pub) {
				t.Errorf("UnmarshalPrivate public: got %x, want %x", gotPrivKey.Public().Bytes(), pub.Bytes())
			}

			privJSON, err := json.Marshal(privJWK)
			if err != nil {
				t.Fatalf("json.Marshal: %v", err)
			}
			wantPrivJSON := `{"alg":"` + tc.alg + `","kty":"AKP","priv":"` + wantSeed + `","pub":"` + wantPub + `"}`
			if got := string(privJSON); got != wantPrivJSON {
				t.Errorf("MarshalPrivate JSON: got %s, want %s", got, wantPrivJSON)
			}
			gotPrivJSON, err := jwkutil.PrivateFromJWK(privJSON)
			if err != nil {
				t.Fatalf("PrivateFromJWK: %v", err)
			}
			if got, ok := gotPrivJSON.(*mldsa.PrivateKey); !ok {
				t.Fatalf("PrivateFromJWK: got %T, want *mldsa.PrivateKey", gotPrivJSON)
			} else if !got.Equal(priv) {
				t.Errorf("PrivateFromJWK: got != want (%s)", tc.name)
			}
		})
	}
}

// TestAKPCrossSetRejection checks a key never parses under another parameter set's alg.
func TestAKPCrossSetRejection(t *testing.T) {
	cases := akpCases()
	privs := make([]*mldsa.PrivateKey, len(cases))
	for i, tc := range cases {
		privs[i] = akpMustPriv(t, tc, akpSeed(byte(0x40+i)))
	}
	for i, src := range cases {
		pub := akpB64(privs[i].Public().Bytes())
		seed := akpB64(privs[i].Bytes())
		for j, dst := range cases {
			if i == j {
				continue
			}
			t.Run(src.name+" pub as "+dst.name, func(t *testing.T) {
				_, err := jwkutil.Unmarshal(map[string]any{"kty": "AKP", "alg": dst.alg, "pub": pub})
				if err == nil {
					t.Fatalf("Unmarshal(%s pub, alg %s): got nil error, want cross-set rejection", src.name, dst.name)
				}
				if !errors.Is(err, jwkutil.ErrInvalidMember) {
					t.Errorf("Unmarshal(%s pub, alg %s): got %v, want errors.Is ErrInvalidMember", src.name, dst.name, err)
				}
			})
			t.Run(src.name+" priv as "+dst.name, func(t *testing.T) {
				m := map[string]any{"kty": "AKP", "alg": dst.alg, "pub": pub, "priv": seed}
				_, err := jwkutil.UnmarshalPrivate(m)
				if err == nil {
					t.Fatalf("UnmarshalPrivate(%s key, alg %s): got nil error, want cross-set rejection", src.name, dst.name)
				}
				if !errors.Is(err, jwkutil.ErrInvalidMember) {
					t.Errorf("UnmarshalPrivate(%s key, alg %s): got %v, want errors.Is ErrInvalidMember", src.name, dst.name, err)
				}
			})
		}
	}
}

// TestAKPBadPubPrivLengths checks malformed pub and priv encodings are rejected.
func TestAKPBadPubPrivLengths(t *testing.T) {
	cases := akpCases()
	tc := cases[0]
	priv := akpMustPriv(t, tc, akpSeed(0x50))
	pub := priv.Public().Bytes()
	seed := priv.Bytes()
	other := akpMustPriv(t, cases[1], akpSeed(0x51)).Public().Bytes()

	tests := []struct {
		name    string
		m       map[string]any
		private bool
	}{
		{"pub empty", map[string]any{"kty": "AKP", "alg": tc.alg, "pub": ""}, false},
		{"pub 1 byte short", map[string]any{"kty": "AKP", "alg": tc.alg, "pub": akpB64(pub[:len(pub)-1])}, false},
		{"pub 1 byte long", map[string]any{"kty": "AKP", "alg": tc.alg, "pub": akpB64(append(append([]byte(nil), pub...), 0))}, false},
		{"pub 65-size bytes under 44 alg", map[string]any{"kty": "AKP", "alg": tc.alg, "pub": akpB64(other)}, false},
		{"pub invalid base64url", map[string]any{"kty": "AKP", "alg": tc.alg, "pub": "!!!!"}, false},
		{"pub padded base64url", map[string]any{"kty": "AKP", "alg": tc.alg, "pub": akpB64(pub) + "="}, false},
		{"priv empty", map[string]any{"kty": "AKP", "alg": tc.alg, "pub": akpB64(pub), "priv": ""}, true},
		{"priv 31 bytes", map[string]any{"kty": "AKP", "alg": tc.alg, "pub": akpB64(pub), "priv": akpB64(seed[:mldsa.SeedSize-1])}, true},
		{"priv 33 bytes", map[string]any{"kty": "AKP", "alg": tc.alg, "pub": akpB64(pub), "priv": akpB64(append(append([]byte(nil), seed...), 0))}, true},
		{"priv 64 bytes", map[string]any{"kty": "AKP", "alg": tc.alg, "pub": akpB64(pub), "priv": akpB64(make([]byte, 2*mldsa.SeedSize))}, true},
		{"priv invalid base64url", map[string]any{"kty": "AKP", "alg": tc.alg, "pub": akpB64(pub), "priv": "!!!!"}, true},
		{"priv padded base64url", map[string]any{"kty": "AKP", "alg": tc.alg, "pub": akpB64(pub), "priv": akpB64(seed) + "="}, true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var err error
			if tt.private {
				_, err = jwkutil.UnmarshalPrivate(tt.m)
			} else {
				_, err = jwkutil.Unmarshal(tt.m)
			}
			if err == nil {
				t.Fatalf("%s: got nil error, want ErrInvalidMember", tt.name)
			}
			if !errors.Is(err, jwkutil.ErrInvalidMember) {
				t.Errorf("%s: got %v, want errors.Is ErrInvalidMember", tt.name, err)
			}
		})
	}
}

// TestAKPInvalidMembers checks missing, wrong-typed, wrong-alg, and inconsistent AKP members.
func TestAKPInvalidMembers(t *testing.T) {
	tc := akpCases()[0]
	priv := akpMustPriv(t, tc, akpSeed(0x60))
	pubB64 := akpB64(priv.Public().Bytes())
	seedB64 := akpB64(priv.Bytes())
	other := akpMustPriv(t, tc, akpSeed(0x61))
	otherPubB64 := akpB64(other.Public().Bytes())
	otherSeedB64 := akpB64(other.Bytes())

	tests := []struct {
		name    string
		m       map[string]any
		private bool
		want    error
	}{
		{"nil map public", nil, false, jwkutil.ErrInvalidMember},
		{"nil map private", nil, true, jwkutil.ErrInvalidMember},
		{"missing kty", map[string]any{"alg": tc.alg, "pub": pubB64}, false, jwkutil.ErrMissingMember},
		{"numeric kty 7", map[string]any{"kty": 7, "alg": tc.alg, "pub": pubB64}, false, jwkutil.ErrInvalidMember},
		{"string kty 7", map[string]any{"kty": "7", "alg": tc.alg, "pub": pubB64}, false, jwkutil.ErrUnsupportedKty},
		{"missing alg public", map[string]any{"kty": "AKP", "pub": pubB64}, false, jwkutil.ErrAlgRequired},
		{"missing alg private", map[string]any{"kty": "AKP", "pub": pubB64, "priv": seedB64}, true, jwkutil.ErrAlgRequired},
		{"alg none public", map[string]any{"kty": "AKP", "alg": "none", "pub": pubB64}, false, jwkutil.ErrAlgNone},
		{"alg none private", map[string]any{"kty": "AKP", "alg": "none", "pub": pubB64, "priv": seedB64}, true, jwkutil.ErrAlgNone},
		{"alg EdDSA", map[string]any{"kty": "AKP", "alg": "EdDSA", "pub": pubB64}, false, jwkutil.ErrAlgMismatch},
		{"alg unknown", map[string]any{"kty": "AKP", "alg": "ML-DSA-99", "pub": pubB64}, false, jwkutil.ErrAlgMismatch},
		{"missing pub public", map[string]any{"kty": "AKP", "alg": tc.alg}, false, jwkutil.ErrMissingMember},
		{"missing pub private", map[string]any{"kty": "AKP", "alg": tc.alg, "priv": seedB64}, true, jwkutil.ErrMissingMember},
		{"non-string pub", map[string]any{"kty": "AKP", "alg": tc.alg, "pub": 123}, false, jwkutil.ErrInvalidMember},
		{"priv present in public JWK", map[string]any{"kty": "AKP", "alg": tc.alg, "pub": pubB64, "priv": seedB64}, false, jwkutil.ErrInvalidMember},
		{"d present in public JWK", map[string]any{"kty": "AKP", "alg": tc.alg, "pub": pubB64, "d": seedB64}, false, jwkutil.ErrInvalidMember},
		{"missing priv", map[string]any{"kty": "AKP", "alg": tc.alg, "pub": pubB64}, true, jwkutil.ErrMissingMember},
		{"non-string priv", map[string]any{"kty": "AKP", "alg": tc.alg, "pub": pubB64, "priv": []byte{1}}, true, jwkutil.ErrInvalidMember},
		{"priv derives other pub", map[string]any{"kty": "AKP", "alg": tc.alg, "pub": otherPubB64, "priv": seedB64}, true, jwkutil.ErrKeyInconsistent},
		{"priv swapped within set", map[string]any{"kty": "AKP", "alg": tc.alg, "pub": pubB64, "priv": otherSeedB64}, true, jwkutil.ErrKeyInconsistent},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var err error
			if tt.private {
				_, err = jwkutil.UnmarshalPrivate(tt.m)
			} else {
				_, err = jwkutil.Unmarshal(tt.m)
			}
			if err == nil {
				t.Fatalf("%s: got nil error, want errors.Is %v", tt.name, tt.want)
			}
			if !errors.Is(err, tt.want) {
				t.Errorf("%s: got %v, want errors.Is %v", tt.name, err, tt.want)
			}
		})
	}
}

// TestAKPMarshalUnsupported checks typed-nil ML-DSA keys fail without panicking.
func TestAKPMarshalUnsupported(t *testing.T) {
	var nilPub *mldsa.PublicKey
	if _, err := jwkutil.Marshal(nilPub); !errors.Is(err, jwkutil.ErrUnsupportedKeyType) {
		t.Errorf("Marshal(nil *mldsa.PublicKey): got %v, want errors.Is ErrUnsupportedKeyType", err)
	}
	var nilPriv *mldsa.PrivateKey
	if _, err := jwkutil.MarshalPrivate(nilPriv); !errors.Is(err, jwkutil.ErrUnsupportedKeyType) {
		t.Errorf("MarshalPrivate(nil *mldsa.PrivateKey): got %v, want errors.Is ErrUnsupportedKeyType", err)
	}
}
