package jwkutil

import (
	"testing"
)

// FuzzPublicFromJWK asserts the JWK public-key parser never panics on arbitrary
// JSON, including off-curve and cross-algorithm material (the DoS class fixed by
// validateECPoint before elliptic.MarshalCompressed).
func FuzzPublicFromJWK(f *testing.F) {
	f.Add([]byte(`{"kty":"EC","crv":"P-256","x":"","y":""}`))
	f.Add([]byte(`{"kty":"EC","crv":"secp256k1","x":"__________________________________________8","y":"__________________________________________8"}`))
	f.Add([]byte(`{"kty":"OKP","crv":"Ed25519","x":""}`))
	f.Add([]byte(`{"kty":"RSA","n":"","e":""}`))
	f.Add([]byte(`not json`))
	f.Fuzz(func(t *testing.T, data []byte) {
		_, _ = PublicFromJWK(data) // must not panic
	})
}

// FuzzUnmarshalPrivate mirrors FuzzPublicFromJWK for the private-key path.
func FuzzUnmarshalPrivate(f *testing.F) {
	f.Add([]byte(`{"kty":"EC","crv":"P-256","x":"","y":"","d":""}`))
	f.Add([]byte(`{"kty":"EC","crv":"secp256k1","x":"__________________________________________8","y":"__________________________________________8","d":"__________________________________________8"}`))
	f.Fuzz(func(t *testing.T, data []byte) {
		_, _ = PrivateFromJWK(data) // must not panic
	})
}
