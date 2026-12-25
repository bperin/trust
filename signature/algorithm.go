// Package signature provides a unified signature dispatch with a
// canonical Algorithm type carrying the JOSE string name and COSE
// int64 label for each registered algorithm. The registry is
// populated by init() in each per-algorithm file; no exported
// registration API exists.
package signature

// Algorithm is a canonical signature algorithm identifier carrying
// both the JOSE string name and COSE int64 label for a registered
// algorithm. It is integer-backed so it can be used in const
// declarations, compared with ==, and used as a map key.
type Algorithm int

// Supported signature algorithms; the integer values are append-only because Proof.Algorithm is JSON on the wire.
const (
	AlgorithmEdDSA  Algorithm = 1
	AlgorithmES256K Algorithm = 2
	AlgorithmES256  Algorithm = 3
	AlgorithmES384  Algorithm = 4
	AlgorithmPS256  Algorithm = 5
	AlgorithmPS384  Algorithm = 6
	AlgorithmPS512  Algorithm = 7
	AlgorithmRS256  Algorithm = 8
	AlgorithmRS384  Algorithm = 9
	AlgorithmRS512  Algorithm = 10

	// ML-DSA JOSE names and COSE labels are registered in [RFC 9964].
	AlgorithmMLDSA44 Algorithm = 11
	AlgorithmMLDSA65 Algorithm = 12
	AlgorithmMLDSA87 Algorithm = 13
)

// algorithmInfo holds the JOSE and COSE identifiers and signing capability for an algorithm.
type algorithmInfo struct {
	jose    string
	cose    int64
	canSign bool
}

// algorithmTable maps each Algorithm constant to its wire-format
// identifiers and signing capability. Index 0 is unused; the zero
// Algorithm value represents "unregistered".
var algorithmTable = [...]algorithmInfo{
	AlgorithmEdDSA:  {"EdDSA", -8, true},
	AlgorithmES256K: {"ES256K", -47, true},
	AlgorithmES256:  {"ES256", -7, true},
	AlgorithmES384:  {"ES384", -35, true},
	AlgorithmPS256:  {"PS256", -37, true},
	AlgorithmPS384:  {"PS384", -38, true},
	AlgorithmPS512:  {"PS512", -39, true},
	AlgorithmRS256:  {"RS256", -257, false},
	AlgorithmRS384:  {"RS384", -258, false},
	AlgorithmRS512:  {"RS512", -259, false},

	AlgorithmMLDSA44: {"ML-DSA-44", -48, true},
	AlgorithmMLDSA65: {"ML-DSA-65", -49, true},
	AlgorithmMLDSA87: {"ML-DSA-87", -50, true},
}

// JOSE returns the JOSE algorithm name ([RFC 7518], [RFC 8812]).
// It returns "" for unregistered Algorithm values.
func (a Algorithm) JOSE() string {
	if int(a) < 0 || int(a) >= len(algorithmTable) {
		return ""
	}
	return algorithmTable[a].jose
}

// COSE returns the COSE algorithm label ([RFC 8152], [RFC 9053]).
// It returns 0 for unregistered Algorithm values.
func (a Algorithm) COSE() int64 {
	if int(a) < 0 || int(a) >= len(algorithmTable) {
		return 0
	}
	return algorithmTable[a].cose
}

// CanSign reports whether alg is registered to produce new signatures; RS256, RS384, and RS512 are verify-only.
func CanSign(alg Algorithm) bool {
	if int(alg) < 0 || int(alg) >= len(algorithmTable) {
		return false
	}
	return algorithmTable[alg].canSign
}

// AlgorithmForJOSE resolves a JOSE algorithm name to the canonical
// Algorithm. It returns false if the name is not registered.
func AlgorithmForJOSE(name string) (Algorithm, bool) {
	for i := Algorithm(1); int(i) < len(algorithmTable); i++ {
		if algorithmTable[i].jose == name {
			return i, true
		}
	}
	return 0, false
}

// AlgorithmForCOSE resolves a COSE algorithm label to the canonical
// Algorithm. It returns false if the label is not registered.
func AlgorithmForCOSE(label int64) (Algorithm, bool) {
	for i := Algorithm(1); int(i) < len(algorithmTable); i++ {
		if algorithmTable[i].cose == label {
			return i, true
		}
	}
	return 0, false
}
