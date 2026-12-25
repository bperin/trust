package signature

import (
	"crypto"

	"github.com/bperin/trust/crypto/mldsa"
)

// init registers ML-DSA-44, ML-DSA-65, and ML-DSA-87 for signing and verification [FIPS 204].
func init() {
	registerMLDSA(AlgorithmMLDSA44)
	registerMLDSA(AlgorithmMLDSA65)
	registerMLDSA(AlgorithmMLDSA87)
}

// registerMLDSA wires one ML-DSA algorithm to parameter-set-checked sign and verify closures.
func registerMLDSA(alg Algorithm) {
	register(alg,
		func(key crypto.PrivateKey, msg []byte) ([]byte, error) {
			k, ok := key.(*mldsa.PrivateKey)
			if !ok {
				return nil, &ErrAlgMismatch{Expected: alg, Got: algForPrivateKey(key)}
			}
			if got, err := mldsaAlgForParameterSet(k.ParameterSet()); err != nil || got != alg {
				return nil, &ErrAlgMismatch{Expected: alg, Got: got}
			}
			return k.Sign(msg), nil
		},
		func(key crypto.PublicKey, sig, msg []byte) (bool, error) {
			k, ok := key.(*mldsa.PublicKey)
			if !ok {
				return false, &ErrAlgMismatch{Expected: alg, Got: algForPublicKey(key)}
			}
			if got, err := mldsaAlgForParameterSet(k.ParameterSet()); err != nil || got != alg {
				return false, &ErrAlgMismatch{Expected: alg, Got: got}
			}
			return k.Verify(sig, msg), nil
		},
	)
}
