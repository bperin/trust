package verification

import (
	stded25519 "crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"fmt"
	"math/big"
	"net/url"
	"testing"
	"time"

	trusted25519 "github.com/bperin/trust/crypto/ed25519"
	x509util "github.com/bperin/trust/identity/x509"
)

// x509TestCA is a test certification authority for the X.509 bridge tests.
type x509TestCA struct {
	cert *x509.Certificate
	key  stded25519.PrivateKey
}

// newX509TestCA creates an Ed25519 CA certificate; a nil parent makes it self-signed.
func newX509TestCA(t *testing.T, now time.Time, serial int64, parent *x509TestCA) *x509TestCA {
	t.Helper()
	pub, priv, err := stded25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generate CA key: %v", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(serial),
		Subject:               pkix.Name{CommonName: fmt.Sprintf("trust x509 test CA %d", serial)},
		NotBefore:             now.Add(-24 * time.Hour),
		NotAfter:              now.Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	parentCert, signer := tmpl, priv
	if parent != nil {
		parentCert, signer = parent.cert, parent.key
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, parentCert, pub, signer)
	if err != nil {
		t.Fatalf("create CA certificate: %v", err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatalf("parse CA certificate: %v", err)
	}
	return &x509TestCA{cert: cert, key: priv}
}

// x509LeafOpts tunes the generated leaf certificate and identity input.
type x509LeafOpts struct {
	san               string
	dnsSAN            bool
	wrongKey          bool
	expired           bool
	future            bool
	intermediate      bool
	wrongIssuer       bool
	selfSigned        bool
	leafEKUs          []x509.ExtKeyUsage
	identityKeyUsages []x509.ExtKeyUsage
}

// fixtureRootEd25519 returns the fixture root authority key as a stdlib Ed25519 public key.
func fixtureRootEd25519(t *testing.T, f *fixture) stded25519.PublicKey {
	t.Helper()
	pub, ok := f.rootPub.(*trusted25519.PublicKey)
	if !ok {
		t.Fatalf("fixture root key = %T, want *ed25519.PublicKey", f.rootPub)
	}
	raw := pub.Bytes()
	return stded25519.PublicKey(raw[:])
}

// buildX509Identity issues a leaf certificate whose key and SAN bind to the fixture root authority.
func buildX509Identity(t *testing.T, f *fixture, o x509LeafOpts) *X509Identity {
	t.Helper()
	if o.selfSigned {
		return buildSelfSignedX509Identity(t, f, o)
	}
	rootCA := newX509TestCA(t, f.now, 1, nil)
	issuerCA := rootCA
	if o.wrongIssuer {
		issuerCA = newX509TestCA(t, f.now, 2, nil)
	}
	parent := issuerCA
	var intermediates []*x509util.Certificate
	if o.intermediate {
		interCA := newX509TestCA(t, f.now, 3, rootCA)
		parent = interCA
		inter, err := x509util.ParseCertificate(interCA.cert.Raw)
		if err != nil {
			t.Fatalf("parse intermediate certificate: %v", err)
		}
		intermediates = append(intermediates, inter)
	}
	leafPub := fixtureRootEd25519(t, f)
	if o.wrongKey {
		wrong, _, err := stded25519.GenerateKey(rand.Reader)
		if err != nil {
			t.Fatalf("generate wrong leaf key: %v", err)
		}
		leafPub = wrong
	}
	notBefore, notAfter := f.now.Add(-time.Hour), f.now.Add(time.Hour)
	switch {
	case o.expired:
		notBefore, notAfter = f.now.Add(-2*time.Hour), f.now.Add(-time.Hour)
	case o.future:
		notBefore, notAfter = f.now.Add(30*time.Minute), f.now.Add(90*time.Minute)
	}
	ekus := o.leafEKUs
	if ekus == nil {
		ekus = []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}
	}
	san := o.san
	if san == "" {
		san = f.chain[len(f.chain)-1].Authority.Subject
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(10),
		Subject:      pkix.Name{CommonName: "trust x509 test leaf"},
		NotBefore:    notBefore,
		NotAfter:     notAfter,
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  ekus,
	}
	if o.dnsSAN {
		tmpl.DNSNames = []string{san}
	} else {
		uri, err := url.Parse(san)
		if err != nil {
			t.Fatalf("parse SAN URI %q: %v", san, err)
		}
		tmpl.URIs = []*url.URL{uri}
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, parent.cert, leafPub, parent.key)
	if err != nil {
		t.Fatalf("create leaf certificate: %v", err)
	}
	leaf, err := x509util.ParseCertificate(der)
	if err != nil {
		t.Fatalf("parse leaf certificate: %v", err)
	}
	roots := x509.NewCertPool()
	roots.AddCert(rootCA.cert)
	certs := append([]*x509util.Certificate{leaf}, intermediates...)
	return &X509Identity{Certificates: certs, Roots: roots, KeyUsages: o.identityKeyUsages}
}

// buildSelfSignedX509Identity issues one certificate that is both the leaf and the root.
func buildSelfSignedX509Identity(t *testing.T, f *fixture, o x509LeafOpts) *X509Identity {
	t.Helper()
	priv, ok := f.rootPriv.(*trusted25519.PrivateKey)
	if !ok {
		t.Fatalf("fixture root private key = %T, want *ed25519.PrivateKey", f.rootPriv)
	}
	san := o.san
	if san == "" {
		san = f.chain[len(f.chain)-1].Authority.Subject
	}
	uri, err := url.Parse(san)
	if err != nil {
		t.Fatalf("parse SAN URI %q: %v", san, err)
	}
	ekus := o.leafEKUs
	if ekus == nil {
		ekus = []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(20),
		Subject:               pkix.Name{CommonName: "trust x509 self-signed leaf"},
		NotBefore:             f.now.Add(-time.Hour),
		NotAfter:              f.now.Add(time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign,
		ExtKeyUsage:           ekus,
		URIs:                  []*url.URL{uri},
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, fixtureRootEd25519(t, f), priv.StdKey())
	if err != nil {
		t.Fatalf("create self-signed certificate: %v", err)
	}
	stdCert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatalf("parse self-signed certificate: %v", err)
	}
	cert, err := x509util.ParseCertificate(der)
	if err != nil {
		t.Fatalf("parse self-signed certificate: %v", err)
	}
	roots := x509.NewCertPool()
	roots.AddCert(stdCert)
	return &X509Identity{Certificates: []*x509util.Certificate{cert}, Roots: roots, KeyUsages: o.identityKeyUsages}
}

// TestX509Binding covers valid, mismatched, expired, and wrong-issuer X.509 identities.
func TestX509Binding(t *testing.T) {
	t.Parallel()
	f := buildFixture(t)
	tests := []struct {
		name        string
		opts        x509LeafOpts
		nilResolver bool
		nowOffset   time.Duration
		wantErr     error
	}{
		{name: "valid chain with URI SAN and root key"},
		{name: "valid chain with DNS SAN and root key", opts: x509LeafOpts{dnsSAN: true}},
		{name: "valid chain with intermediate certificate", opts: x509LeafOpts{intermediate: true}},
		{name: "valid self-signed certificate", opts: x509LeafOpts{selfSigned: true}},
		{name: "valid chain without DID resolver", nilResolver: true},
		{name: "valid chain at input time", opts: x509LeafOpts{future: true}, nowOffset: time.Hour},
		{name: "mismatched SAN is rejected", opts: x509LeafOpts{san: "did:trust:someone-else"}, wantErr: ErrKeyBinding},
		{name: "mismatched key is rejected", opts: x509LeafOpts{wrongKey: true}, wantErr: ErrKeyBinding},
		{name: "expired leaf is rejected", opts: x509LeafOpts{expired: true}, wantErr: ErrAuthorityInvalid},
		{name: "chain from another issuer is rejected", opts: x509LeafOpts{wrongIssuer: true}, wantErr: ErrAuthorityInvalid},
		{name: "leaf EKU mismatch is rejected", opts: x509LeafOpts{leafEKUs: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}}, wantErr: ErrAuthorityInvalid},
		{name: "leaf EKU with matching key usage passes", opts: x509LeafOpts{
			leafEKUs:          []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
			identityKeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
		}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			in := f.inputs()
			if tt.nilResolver {
				in.IdentityResolver = nil
			}
			if tt.nowOffset != 0 {
				in.Now = f.now.Add(tt.nowOffset)
			}
			in.X509 = buildX509Identity(t, f, tt.opts)
			res, err := NewEngine().Verify(in)
			if err != nil {
				t.Fatalf("Verify: %v", err)
			}
			if got, want := res.Valid, tt.wantErr == nil; got != want {
				t.Errorf("Valid = %v, want %v (failures=%v)", got, want, res.Failures)
			}
			wantStatus := CheckPassed
			if tt.wantErr != nil {
				wantStatus = CheckFailed
			}
			if got, want := checkStatus(res, CheckX509Binding), wantStatus; got != want {
				t.Errorf("CheckX509Binding status = %v, want %v", got, want)
			}
			fail := failureFor(res, CheckX509Binding)
			if tt.wantErr == nil {
				if got, want := fail != nil, false; got != want {
					t.Errorf("CheckX509Binding failure present = %v, want %v", got, want)
				}
				return
			}
			if fail == nil {
				t.Fatalf("CheckX509Binding failure missing, want %v", tt.wantErr)
			}
			if got, want := errors.Is(fail.Err, tt.wantErr), true; got != want {
				t.Errorf("errors.Is(%v, %v) = %v, want %v", fail.Err, tt.wantErr, got, want)
			}
			if got, want := len(res.Failures), 1; got != want {
				t.Errorf("failures = %d, want %d: %v", got, want, res.Failures)
			}
		})
	}
}

// TestX509Binding_RequireIdentity covers WithRequireIdentity with and without X.509 identity proof.
func TestX509Binding_RequireIdentity(t *testing.T) {
	t.Parallel()
	f := buildFixture(t)
	tests := []struct {
		name         string
		x509         *x509LeafOpts
		nilResolver  bool
		wantValid    bool
		wantFailures map[CheckID]error
	}{
		{
			name:         "X509 satisfies identity without DID resolver",
			x509:         &x509LeafOpts{},
			nilResolver:  true,
			wantValid:    true,
			wantFailures: map[CheckID]error{},
		},
		{
			name:         "X509 satisfies identity alongside DID resolver",
			x509:         &x509LeafOpts{},
			wantValid:    true,
			wantFailures: map[CheckID]error{},
		},
		{
			name:        "no resolver and no X509 fails identity",
			nilResolver: true,
			wantValid:   false,
			wantFailures: map[CheckID]error{
				CheckIdentity:   ErrIdentityRequired,
				CheckKeyBinding: ErrIdentityRequired,
			},
		},
		{
			name:        "invalid X509 without resolver fails binding",
			x509:        &x509LeafOpts{san: "did:trust:someone-else"},
			nilResolver: true,
			wantValid:   false,
			wantFailures: map[CheckID]error{
				CheckX509Binding: ErrKeyBinding,
			},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			in := f.inputs()
			if tt.nilResolver {
				in.IdentityResolver = nil
			}
			if tt.x509 != nil {
				in.X509 = buildX509Identity(t, f, *tt.x509)
			}
			res, err := NewEngine(WithRequireIdentity()).Verify(in)
			if err != nil {
				t.Fatalf("Verify: %v", err)
			}
			if got, want := res.Valid, tt.wantValid; got != want {
				t.Errorf("Valid = %v, want %v (failures=%v)", got, want, res.Failures)
			}
			gotFailures := make(map[CheckID]error, len(res.Failures))
			for _, failure := range res.Failures {
				gotFailures[failure.Check] = failure.Err
			}
			if got, want := len(gotFailures), len(tt.wantFailures); got != want {
				t.Errorf("failure checks = %v, want %v", gotFailures, tt.wantFailures)
			}
			for check, wantErr := range tt.wantFailures {
				gotErr, ok := gotFailures[check]
				if !ok {
					t.Errorf("failure for %s missing, want %v", check, wantErr)
					continue
				}
				if got, want := errors.Is(gotErr, wantErr), true; got != want {
					t.Errorf("errors.Is(%v, %v) = %v, want %v", gotErr, wantErr, got, want)
				}
			}
		})
	}
}

// TestCheckX509Binding_NilSkips asserts the X.509 check is skipped when no identity is supplied.
func TestCheckX509Binding_NilSkips(t *testing.T) {
	t.Parallel()
	f := buildFixture(t)
	if _, err := runSingleCheck(t, f, checkX509Binding); !errors.Is(err, errSkipCheck) {
		t.Errorf("checkX509Binding without X509 = %v, want errSkipCheck", err)
	}
	res, err := NewEngine().Verify(f.inputs())
	if err != nil {
		t.Fatalf("Verify: %v", err)
	}
	if got, want := checkStatus(res, CheckX509Binding), CheckSkipped; got != want {
		t.Errorf("CheckX509Binding status = %v, want %v", got, want)
	}
	if got, want := res.Valid, true; got != want {
		t.Errorf("Valid = %v, want %v", got, want)
	}
}

// TestCheckX509Binding_InvalidChainInputs rejects an empty chain and a nil roots pool.
func TestCheckX509Binding_InvalidChainInputs(t *testing.T) {
	t.Parallel()
	f := buildFixture(t)
	valid := buildX509Identity(t, f, x509LeafOpts{})
	tests := []struct {
		name string
		id   *X509Identity
	}{
		{name: "empty certificate chain", id: &X509Identity{Roots: valid.Roots}},
		{name: "nil roots pool", id: &X509Identity{Certificates: valid.Certificates}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			in := f.inputs()
			in.X509 = tt.id
			res, err := NewEngine().Verify(in)
			if err != nil {
				t.Fatalf("Verify: %v", err)
			}
			if got, want := res.Valid, false; got != want {
				t.Errorf("Valid = %v, want %v", got, want)
			}
			fail := failureFor(res, CheckX509Binding)
			if fail == nil {
				t.Fatalf("CheckX509Binding failure missing, want %v", ErrAuthorityInvalid)
			}
			if got, want := errors.Is(fail.Err, ErrAuthorityInvalid), true; got != want {
				t.Errorf("errors.Is(%v, %v) = %v, want %v", fail.Err, ErrAuthorityInvalid, got, want)
			}
		})
	}
}

// TestX509Binding_NoResolverIdentityChecks asserts identity and key binding pass on X.509 alone.
func TestX509Binding_NoResolverIdentityChecks(t *testing.T) {
	t.Parallel()
	f := buildFixture(t)
	checks := []struct {
		name string
		run  checkFunc
	}{
		{name: "CheckIdentity", run: checkIdentity},
		{name: "CheckKeyBinding", run: checkKeyBinding},
	}
	for _, tt := range checks {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			in := f.inputs()
			in.IdentityResolver = nil
			in.X509 = buildX509Identity(t, f, x509LeafOpts{})
			prov, err := BuildProvenance(in)
			if err != nil {
				t.Fatalf("BuildProvenance: %v", err)
			}
			ctx := &checkContext{in: in, now: f.now, prov: prov, e: NewEngine(WithRequireIdentity()), hop: -1}
			if got, want := tt.run(ctx), error(nil); got != want {
				t.Errorf("%s with X509 and no resolver = %v, want %v", tt.name, got, want)
			}
		})
	}
}
