package mldsa_test

import (
	"testing"

	"github.com/bperin/trust/crypto/mldsa"
)

// FuzzMLDSAVerify asserts ML-DSA verification and public-key parsing never panic on arbitrary bytes.
func FuzzMLDSAVerify(f *testing.F) {
	var pubs []*mldsa.PublicKey
	for _, set := range allSets() {
		priv, pub, err := set.generate()
		if err != nil {
			f.Fatalf("generate %s: %v", set.name, err)
		}
		pubs = append(pubs, pub)
		msg := []byte("fuzz seed message")
		f.Add(priv.Sign(msg), msg)
	}
	parsers := []func([]byte) (*mldsa.PublicKey, error){
		mldsa.NewPublicKey44,
		mldsa.NewPublicKey65,
		mldsa.NewPublicKey87,
	}
	f.Add([]byte{}, []byte{})
	f.Add(make([]byte, 2420), []byte("zero signature"))
	f.Add(make([]byte, 4628), []byte("oversized signature"))

	f.Fuzz(func(t *testing.T, sig, msg []byte) {
		for _, pub := range pubs {
			_ = pub.Verify(sig, msg)
		}
		for _, parse := range parsers {
			if key, err := parse(sig); err == nil {
				_ = key.Verify(sig, msg)
			}
		}
	})
}
