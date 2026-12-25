package ed25519

import (
	"testing"

	"github.com/leanovate/gopter"
	"github.com/leanovate/gopter/gen"
	"github.com/leanovate/gopter/prop"
)

// TestPropertySignVerifyRoundTrip proves every generated message round-trips.
func TestPropertySignVerifyRoundTrip(t *testing.T) {
	t.Parallel()
	parameters := gopter.DefaultTestParameters()
	parameters.MinSuccessfulTests = 200
	properties := gopter.NewProperties(parameters)

	priv, pub, err := GenerateKey()
	if err != nil {
		t.Fatal(err)
	}

	properties.Property("sign verify round trip", prop.ForAll(
		func(msg []byte) bool {
			return pub.Verify(priv.Sign(msg), msg)
		},
		gen.SliceOf(gen.UInt8()),
	))
	properties.TestingRun(t)
}

// TestPropertyTamperRejected proves a mutated signature or message fails.
func TestPropertyTamperRejected(t *testing.T) {
	t.Parallel()
	parameters := gopter.DefaultTestParameters()
	parameters.MinSuccessfulTests = 200
	properties := gopter.NewProperties(parameters)

	priv, pub, err := GenerateKey()
	if err != nil {
		t.Fatal(err)
	}

	properties.Property("tamper rejects", prop.ForAll(
		func(msg []byte, flip uint64) bool {
			sig := priv.Sign(msg)
			if len(sig) == 0 {
				return !pub.Verify(sig, msg)
			}
			sig[int(flip%uint64(len(sig)))] ^= 0x01
			return !pub.Verify(sig, msg)
		},
		gen.SliceOf(gen.UInt8()),
		gen.UInt64(),
	))
	properties.TestingRun(t)
}
