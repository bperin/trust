package jwkutil

import (
	"crypto"
	"fmt"

	"github.com/bperin/trust/crypto/mldsa"
	"github.com/bperin/trust/signature"
)

// akpParameterSet resolves an RFC 9964 ML-DSA "alg" to its parameter set.
func akpParameterSet(alg string) (mldsa.ParameterSet, error) {
	if alg == "" {
		return 0, fmt.Errorf("%w: AKP requires alg", ErrAlgRequired)
	}
	a, ok := signature.AlgorithmForJOSE(alg)
	if !ok {
		return 0, fmt.Errorf("%w: %q is not a registered alg", ErrAlgMismatch, alg)
	}
	switch a {
	case signature.AlgorithmMLDSA44:
		return mldsa.ParameterSet44, nil
	case signature.AlgorithmMLDSA65:
		return mldsa.ParameterSet65, nil
	case signature.AlgorithmMLDSA87:
		return mldsa.ParameterSet87, nil
	default:
		return 0, fmt.Errorf("%w: %q is not an ML-DSA alg", ErrAlgMismatch, alg)
	}
}

// marshalAKPPublic encodes an ML-DSA public key as an RFC 9964 AKP JWK.
func marshalAKPPublic(k *mldsa.PublicKey) (map[string]any, error) {
	alg, err := signature.AlgorithmForPublicKey(k)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrUnsupportedKeyType, err)
	}
	raw := k.Bytes()
	if len(raw) == 0 {
		return nil, fmt.Errorf("%w: empty ML-DSA public key", ErrInvalidMember)
	}
	return map[string]any{
		"kty": "AKP",
		"alg": alg.JOSE(),
		"pub": encodeBytes(raw),
	}, nil
}

// marshalAKPPrivate encodes an ML-DSA private key as an RFC 9964 AKP JWK with its 32-byte seed.
func marshalAKPPrivate(k *mldsa.PrivateKey) (map[string]any, error) {
	m, err := marshalAKPPublic(k.Public())
	if err != nil {
		return nil, err
	}
	seed := k.Bytes()
	if len(seed) != mldsa.SeedSize {
		return nil, fmt.Errorf("%w: seed length %d, want %d", ErrInvalidMember, len(seed), mldsa.SeedSize)
	}
	m["priv"] = encodeBytes(seed)
	return m, nil
}

// unmarshalAKPPublic parses an RFC 9964 AKP JWK into an ML-DSA public key.
func unmarshalAKPPublic(m map[string]any, alg string) (crypto.PublicKey, error) {
	params, err := akpParameterSet(alg)
	if err != nil {
		return nil, err
	}
	return akpPublicKey(m, params)
}

// unmarshalAKPPrivate parses an RFC 9964 AKP JWK into an ML-DSA private key.
func unmarshalAKPPrivate(m map[string]any, alg string) (crypto.PrivateKey, error) {
	params, err := akpParameterSet(alg)
	if err != nil {
		return nil, err
	}
	pub, err := akpPublicKey(m, params)
	if err != nil {
		return nil, err
	}
	privStr, err := reqString(m, "priv")
	if err != nil {
		return nil, err
	}
	seed, err := decodeBytes(privStr, mldsa.SeedSize)
	if err != nil {
		return nil, err
	}
	priv, err := params.NewPrivateKey(seed)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrInvalidMember, err)
	}
	if !priv.Public().Equal(pub) {
		return nil, ErrKeyInconsistent
	}
	return priv, nil
}

// akpPublicKey parses the required "pub" member for params.
func akpPublicKey(m map[string]any, params mldsa.ParameterSet) (*mldsa.PublicKey, error) {
	pubStr, err := reqString(m, "pub")
	if err != nil {
		return nil, err
	}
	raw, err := decodeBytes(pubStr, 0)
	if err != nil {
		return nil, err
	}
	key, err := params.NewPublicKey(raw)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrInvalidMember, err)
	}
	return key, nil
}
