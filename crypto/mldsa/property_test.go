package mldsa_test

import (
	"testing"

	"github.com/leanovate/gopter"
	"github.com/leanovate/gopter/gen"
	"github.com/leanovate/gopter/prop"
)

// TestPropertySignVerifyRoundTrip proves every generated message round-trips for every ML-DSA set.
func TestPropertySignVerifyRoundTrip(t *testing.T) {
	t.Parallel()
	for _, set := range allSets() {
		set := set
		t.Run(set.name, func(t *testing.T) {
			t.Parallel()
			parameters := gopter.DefaultTestParameters()
			parameters.MinSuccessfulTests = 200
			properties := gopter.NewProperties(parameters)

			priv, pub, err := set.generate()
			if err != nil {
				t.Fatalf("generate: %v", err)
			}

			properties.Property("sign verify round trip", prop.ForAll(
				func(msg []byte) bool {
					return pub.Verify(priv.Sign(msg), msg)
				},
				gen.SliceOf(gen.UInt8()),
			))
			properties.TestingRun(t)
		})
	}
}

// TestPropertyTamperRejected proves a mutated signature or message fails for every ML-DSA set.
func TestPropertyTamperRejected(t *testing.T) {
	t.Parallel()
	for _, set := range allSets() {
		set := set
		t.Run(set.name, func(t *testing.T) {
			t.Parallel()
			parameters := gopter.DefaultTestParameters()
			parameters.MinSuccessfulTests = 200
			properties := gopter.NewProperties(parameters)

			priv, pub, err := set.generate()
			if err != nil {
				t.Fatalf("generate: %v", err)
			}

			properties.Property("tamper rejects", prop.ForAll(
				func(msg []byte, flip uint64) bool {
					sig := priv.Sign(msg)
					if len(sig) == 0 {
						return !pub.Verify(sig, msg)
					}
					tampered := append([]byte(nil), sig...)
					tampered[int(flip%uint64(len(tampered)))] ^= 0x01
					if pub.Verify(tampered, msg) {
						return false
					}
					badMsg := []byte{0x01}
					if len(msg) > 0 {
						badMsg = append([]byte(nil), msg...)
						badMsg[int(flip%uint64(len(badMsg)))] ^= 0x01
					}
					return !pub.Verify(sig, badMsg)
				},
				gen.SliceOf(gen.UInt8()),
				gen.UInt64(),
			))
			properties.TestingRun(t)
		})
	}
}
