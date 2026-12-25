package x509util

import (
	"crypto"
	stdmldsa "crypto/mldsa"
	"crypto/x509"
	"fmt"

	"github.com/bperin/trust/crypto/mldsa"
)

// mldsaPublicKey constructs the trust ML-DSA wrapper for the RFC 9881 subject key.
func (c *Certificate) mldsaPublicKey() (crypto.PublicKey, error) {
	key, ok := c.cert.PublicKey.(*stdmldsa.PublicKey)
	if !ok {
		return nil, fmt.Errorf("%w: ML-DSA algorithm with non-ML-DSA public key", ErrMalformedCertificate)
	}
	params, ok := mldsaParameterSet(key.Parameters())
	if !ok {
		return nil, fmt.Errorf("%w: unsupported ML-DSA parameters", ErrUnsupportedPublicKeyAlgorithm)
	}
	pub, err := params.NewPublicKey(key.Bytes())
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrMalformedCertificate, err)
	}
	return pub, nil
}

// MarshalSPKI encodes an ML-DSA public key as a DER SubjectPublicKeyInfo per [RFC 9881].
func MarshalSPKI(pub crypto.PublicKey) ([]byte, error) {
	key, ok := pub.(*mldsa.PublicKey)
	if !ok {
		return nil, fmt.Errorf("%w: %T is not an ML-DSA public key", ErrUnsupportedPublicKeyAlgorithm, pub)
	}
	params, ok := stdMLDSAParameters(key.ParameterSet())
	if !ok {
		return nil, fmt.Errorf("%w: ML-DSA parameter set %d", ErrUnsupportedPublicKeyAlgorithm, int(key.ParameterSet()))
	}
	stdKey, err := stdmldsa.NewPublicKey(params, key.Bytes())
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrMalformedCertificate, err)
	}
	der, err := x509.MarshalPKIXPublicKey(stdKey)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrMalformedCertificate, err)
	}
	return der, nil
}

// mldsaParameterSet maps stdlib ML-DSA parameters to the trust parameter set.
func mldsaParameterSet(params stdmldsa.Parameters) (mldsa.ParameterSet, bool) {
	switch params {
	case stdmldsa.MLDSA44():
		return mldsa.ParameterSet44, true
	case stdmldsa.MLDSA65():
		return mldsa.ParameterSet65, true
	case stdmldsa.MLDSA87():
		return mldsa.ParameterSet87, true
	default:
		return 0, false
	}
}

// stdMLDSAParameters maps a trust ML-DSA parameter set to stdlib parameters.
func stdMLDSAParameters(params mldsa.ParameterSet) (stdmldsa.Parameters, bool) {
	switch params {
	case mldsa.ParameterSet44:
		return stdmldsa.MLDSA44(), true
	case mldsa.ParameterSet65:
		return stdmldsa.MLDSA65(), true
	case mldsa.ParameterSet87:
		return stdmldsa.MLDSA87(), true
	default:
		return stdmldsa.Parameters{}, false
	}
}
