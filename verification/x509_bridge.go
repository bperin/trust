package verification

import (
	stdx509 "crypto/x509"
	"fmt"
	"time"

	x509util "github.com/bperin/trust/identity/x509"
)

// X509Identity is an optional X.509 certificate identity proof for the root authority.
type X509Identity struct {
	// Certificates is the certificate chain ordered leaf first; required non-empty.
	Certificates []*x509util.Certificate
	// Roots is the explicit trust-anchor pool; required.
	Roots *stdx509.CertPool
	// KeyUsages optionally restricts the leaf extended key usages; empty means server authentication.
	KeyUsages []stdx509.ExtKeyUsage
}

// checkX509Binding verifies the optional X.509 chain and binds its leaf key and SAN to the root authority; no chain skips.
func checkX509Binding(ctx *checkContext) error {
	id := ctx.in.X509
	if id == nil {
		return errSkipCheck
	}
	if err := verifyX509Chain(id, ctx.now); err != nil {
		return err
	}
	root := ctx.in.Chain[len(ctx.in.Chain)-1]
	return bindX509Leaf(id.Certificates[0], root)
}

// verifyX509Chain validates the certificate path against its roots at now.
func verifyX509Chain(id *X509Identity, now time.Time) error {
	err := x509util.VerifyPath(id.Certificates, id.Roots, x509util.VerifyOptions{
		CurrentTime: now,
		KeyUsages:   id.KeyUsages,
	})
	if err != nil {
		return fmt.Errorf("verification: x509 binding: %w: %w", ErrAuthorityInvalid, err)
	}
	return nil
}

// bindX509Leaf binds the leaf certificate key to the root authority public key and its SAN to the root subject.
func bindX509Leaf(leaf *x509util.Certificate, root AuthorityHop) error {
	pub, err := x509util.PublicKey(leaf)
	if err != nil {
		return fmt.Errorf("verification: x509 binding: %w: leaf public key: %w", ErrKeyBinding, err)
	}
	if !samePublicKey(pub, root.PublicKey) {
		return fmt.Errorf("verification: x509 binding: %w: leaf certificate key does not match root authority key", ErrKeyBinding)
	}
	cert, err := stdx509.ParseCertificate(leaf.Raw())
	if err != nil {
		return fmt.Errorf("verification: x509 binding: %w: leaf certificate: %w", ErrAuthorityInvalid, err)
	}
	if !sanNamesSubject(cert, root.Authority.Subject) {
		return fmt.Errorf("verification: x509 binding: %w: certificate SAN does not name root authority subject %q", ErrKeyBinding, root.Authority.Subject)
	}
	return nil
}

// sanNamesSubject reports whether a URI or DNS SAN equals the authority subject.
func sanNamesSubject(cert *stdx509.Certificate, subject string) bool {
	if subject == "" {
		return false
	}
	for _, uri := range cert.URIs {
		if uri != nil && uri.String() == subject {
			return true
		}
	}
	for _, name := range cert.DNSNames {
		if name == subject {
			return true
		}
	}
	return false
}
