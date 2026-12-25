package x509util_test

import (
	"crypto"
	stded25519 "crypto/ed25519"
	stdmldsa "crypto/mldsa"
	"crypto/rand"
	"crypto/subtle"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"errors"
	"testing"

	"github.com/bperin/trust/crypto/mldsa"
	x509util "github.com/bperin/trust/identity/x509"
)

// mldsaSPKICase pairs an ML-DSA parameter set with its RFC 9881 OID.
type mldsaSPKICase struct {
	name   string
	params mldsa.ParameterSet
	oid    asn1.ObjectIdentifier
}

// mldsaSPKICases returns every ML-DSA parameter set with its RFC 9881 OID.
func mldsaSPKICases() []mldsaSPKICase {
	return []mldsaSPKICase{
		{"ML-DSA-44", mldsa.ParameterSet44, asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 3, 17}},
		{"ML-DSA-65", mldsa.ParameterSet65, asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 3, 18}},
		{"ML-DSA-87", mldsa.ParameterSet87, asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 3, 19}},
	}
}

// mldsaTestSeed returns a deterministic 32-byte seed filled with fill.
func mldsaTestSeed(fill byte) []byte {
	seed := make([]byte, mldsa.SeedSize)
	for i := range seed {
		seed[i] = fill
	}
	return seed
}

// stdMLDSAParams maps a trust ML-DSA parameter set to stdlib parameters.
func stdMLDSAParams(params mldsa.ParameterSet) stdmldsa.Parameters {
	switch params {
	case mldsa.ParameterSet44:
		return stdmldsa.MLDSA44()
	case mldsa.ParameterSet65:
		return stdmldsa.MLDSA65()
	case mldsa.ParameterSet87:
		return stdmldsa.MLDSA87()
	default:
		return stdmldsa.Parameters{}
	}
}

// trustMLDSAPrivateKey derives a trust ML-DSA private key from seed.
func trustMLDSAPrivateKey(t *testing.T, params mldsa.ParameterSet, seed []byte) *mldsa.PrivateKey {
	t.Helper()
	var (
		priv *mldsa.PrivateKey
		err  error
	)
	switch params {
	case mldsa.ParameterSet44:
		priv, err = mldsa.NewPrivateKey44(seed)
	case mldsa.ParameterSet65:
		priv, err = mldsa.NewPrivateKey65(seed)
	case mldsa.ParameterSet87:
		priv, err = mldsa.NewPrivateKey87(seed)
	default:
		t.Fatalf("unsupported ML-DSA parameter set %d", int(params))
	}
	if err != nil {
		t.Fatalf("mldsa.NewPrivateKey: %v", err)
	}
	return priv
}

// TestMLDSASPKIOIDMapping checks each parameter set maps to its RFC 9881 OID.
func TestMLDSASPKIOIDMapping(t *testing.T) {
	for i, tc := range mldsaSPKICases() {
		t.Run(tc.name, func(t *testing.T) {
			if got := tc.params.OID(); !got.Equal(tc.oid) {
				t.Errorf("ParameterSet.OID: got %v, want %v", got, tc.oid)
			}
			priv := trustMLDSAPrivateKey(t, tc.params, mldsaTestSeed(byte(0x80+i)))
			der, err := x509util.MarshalSPKI(priv.Public())
			if err != nil {
				t.Fatalf("MarshalSPKI: %v", err)
			}
			var spki struct {
				Algorithm        pkix.AlgorithmIdentifier
				SubjectPublicKey asn1.BitString
			}
			rest, err := asn1.Unmarshal(der, &spki)
			if err != nil {
				t.Fatalf("asn1.Unmarshal SPKI: %v", err)
			}
			if len(rest) != 0 {
				t.Errorf("SPKI trailing bytes: got %d, want 0", len(rest))
			}
			if got := spki.Algorithm.Algorithm; !got.Equal(tc.oid) {
				t.Errorf("SPKI alg OID: got %v, want %v", got, tc.oid)
			}
			if got := len(spki.Algorithm.Parameters.FullBytes); got != 0 {
				t.Errorf("SPKI alg parameters length: got %d, want 0", got)
			}
			if got, want := spki.SubjectPublicKey.BitLength, len(priv.Public().Bytes())*8; got != want {
				t.Errorf("SPKI public key bits: got %d, want %d", got, want)
			}
			if got, want := spki.SubjectPublicKey.Bytes, priv.Public().Bytes(); subtle.ConstantTimeCompare(got, want) != 1 {
				t.Errorf("SPKI public key bytes: got != want")
			}
		})
	}
}

// TestMLDSASPKIRoundTrip checks ML-DSA SPKI encode and certificate parse round-trips.
func TestMLDSASPKIRoundTrip(t *testing.T) {
	for i, tc := range mldsaSPKICases() {
		t.Run(tc.name, func(t *testing.T) {
			seed := mldsaTestSeed(byte(0x90 + i))
			priv := trustMLDSAPrivateKey(t, tc.params, seed)
			pub := priv.Public()

			der, err := x509util.MarshalSPKI(pub)
			if err != nil {
				t.Fatalf("MarshalSPKI: %v", err)
			}
			parsed, err := x509.ParsePKIXPublicKey(der)
			if err != nil {
				t.Fatalf("x509.ParsePKIXPublicKey: %v", err)
			}
			stdPub, ok := parsed.(*stdmldsa.PublicKey)
			if !ok {
				t.Fatalf("x509.ParsePKIXPublicKey: got %T, want *mldsa.PublicKey", parsed)
			}
			if got, want := stdPub.Parameters(), stdMLDSAParams(tc.params); got != want {
				t.Errorf("parsed parameters: got %v, want %v", got, want)
			}
			if got, want := stdPub.Bytes(), pub.Bytes(); subtle.ConstantTimeCompare(got, want) != 1 {
				t.Errorf("parsed public key bytes: got != want")
			}

			stdPriv, err := stdmldsa.NewPrivateKey(stdMLDSAParams(tc.params), seed)
			if err != nil {
				t.Fatalf("mldsa.NewPrivateKey: %v", err)
			}
			ca := newTestCA(t, stdPriv, "ML-DSA CA")
			cert := wrap(t, ca.cert)
			if got := cert.PublicKeyAlgorithm(); got != x509.MLDSA {
				t.Errorf("PublicKeyAlgorithm: got %v, want ML-DSA", got)
			}
			got, err := cert.PublicKey()
			if err != nil {
				t.Fatalf("Certificate.PublicKey: %v", err)
			}
			gotPub, ok := got.(*mldsa.PublicKey)
			if !ok {
				t.Fatalf("Certificate.PublicKey: got %T, want *mldsa.PublicKey", got)
			}
			if !gotPub.Equal(pub) {
				t.Errorf("Certificate.PublicKey: got %x, want %x", gotPub.Bytes(), pub.Bytes())
			}
		})
	}
}

// TestMLDSASPKIRejectsUnsupported checks MarshalSPKI rejects non-ML-DSA and nil keys.
func TestMLDSASPKIRejectsUnsupported(t *testing.T) {
	edPub, _, err := stded25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("ed25519.GenerateKey: %v", err)
	}
	tests := []struct {
		name string
		pub  crypto.PublicKey
	}{
		{"nil key", nil},
		{"typed nil ML-DSA key", (*mldsa.PublicKey)(nil)},
		{"Ed25519 key", edPub},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := x509util.MarshalSPKI(tt.pub)
			if err == nil {
				t.Fatalf("%s: got nil error, want ErrUnsupportedPublicKeyAlgorithm", tt.name)
			}
			if !errors.Is(err, x509util.ErrUnsupportedPublicKeyAlgorithm) {
				t.Errorf("%s: got %v, want errors.Is ErrUnsupportedPublicKeyAlgorithm", tt.name, err)
			}
		})
	}
}
