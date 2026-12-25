package verification

import (
	"testing"

	"github.com/bperin/trust/crypto/mldsa"
)

// TestSamePublicKeyMLDSA proves ML-DSA keys are comparable for key binding.
func TestSamePublicKeyMLDSA(t *testing.T) {
	t.Parallel()

	priv, pub, err := mldsa.GenerateKey65()
	if err != nil {
		t.Fatalf("GenerateKey65: %v", err)
	}
	_, other, err := mldsa.GenerateKey65()
	if err != nil {
		t.Fatalf("GenerateKey65 second: %v", err)
	}

	got, ok := marshalPublicKey(pub)
	if !ok {
		t.Fatal("marshalPublicKey(*mldsa.PublicKey) not comparable")
	}
	if string(got) != string(pub.Bytes()) {
		t.Error("marshalPublicKey: bytes differ from PublicKey.Bytes()")
	}
	if !samePublicKey(pub, priv.Public()) {
		t.Error("samePublicKey: identical ML-DSA keys reported unequal")
	}
	if samePublicKey(pub, other) {
		t.Error("samePublicKey: distinct ML-DSA keys reported equal")
	}
}
