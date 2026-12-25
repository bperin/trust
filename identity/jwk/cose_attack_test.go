package jwkutil

import (
	"crypto"
	"errors"
	"testing"

	"github.com/bperin/trust/crypto/ed25519"
	"github.com/bperin/trust/signature"
	"github.com/fxamacker/cbor/v2"
	"github.com/veraison/go-cose"
)

// attackCoseAlg resolves a JOSE algorithm name to its trust algorithm.
func attackCoseAlg(t *testing.T, name string) signature.Algorithm {
	t.Helper()
	alg, ok := signature.AlgorithmForJOSE(name)
	if !ok {
		t.Fatalf("unknown JOSE algorithm %q", name)
	}
	return alg
}

// attackUnmarshalCOSE decodes an untagged COSE_Sign1 message.
func attackUnmarshalCOSE(t *testing.T, raw []byte) *cose.UntaggedSign1Message {
	t.Helper()
	var msg cose.UntaggedSign1Message
	if err := msg.UnmarshalCBOR(raw); err != nil {
		t.Fatalf("unmarshal COSE: got %v, want nil", err)
	}
	return &msg
}

// attackMarshalCOSE encodes an untagged COSE_Sign1 message.
func attackMarshalCOSE(t *testing.T, msg *cose.UntaggedSign1Message) []byte {
	t.Helper()
	raw, err := msg.MarshalCBOR()
	if err != nil {
		t.Fatalf("marshal COSE: got %v, want nil", err)
	}
	return raw
}

// TestAttackCOSEAlgorithmConfusion verifies every cross-algorithm COSE key pair is rejected with ErrAlgMismatch.
func TestAttackCOSEAlgorithmConfusion(t *testing.T) {
	t.Parallel()
	keys := roundTripKeys(t)
	payload := []byte("attack payload")

	for _, signer := range keys {
		signer := signer
		signAlg := attackCoseAlg(t, signer.alg)
		message, err := CoseSign(payload, signer.priv, CoseSignOptions{Algorithm: signAlg.COSE()})
		if err != nil {
			t.Fatalf("CoseSign(%s): got %v, want nil", signer.alg, err)
		}
		for _, verifier := range keys {
			if verifier.alg == signer.alg {
				continue
			}
			verifier := verifier
			t.Run(signer.alg+"_message_with_"+verifier.alg+"_key", func(t *testing.T) {
				_, err := CoseVerify(message, verifier.pub, CoseVerifyOptions{})
				if got, want := errors.Is(err, ErrAlgMismatch), true; got != want {
					t.Errorf("CoseVerify(%s message, %s key): got error %v, want errors.Is(_, %v) = %v", signer.alg, verifier.alg, err, ErrAlgMismatch, want)
				}
			})
		}
	}

	ed := attackKeyFor(t, keys, "EdDSA")
	message, err := CoseSign(payload, ed.priv, CoseSignOptions{Algorithm: AlgEdDSA})
	if err != nil {
		t.Fatalf("CoseSign(EdDSA): got %v, want nil", err)
	}
	t.Run("caller_alg_pin_cannot_rescue_cross_alg_key", func(t *testing.T) {
		_, err := CoseVerify(message, attackKeyFor(t, keys, "ES256K").pub, CoseVerifyOptions{Algorithm: AlgEdDSA})
		if got, want := errors.Is(err, ErrAlgMismatch), true; got != want {
			t.Errorf("CoseVerify(EdDSA message, ES256K key, pinned EdDSA): got error %v, want errors.Is(_, %v) = %v", err, ErrAlgMismatch, want)
		}
	})
}

// TestAttackCOSEAlgNoneAndEmptySignature verifies missing alg, alg zero, empty signatures, and malformed input are rejected.
func TestAttackCOSEAlgNoneAndEmptySignature(t *testing.T) {
	t.Parallel()
	keys := roundTripKeys(t)
	ed := attackKeyFor(t, keys, "EdDSA")
	k1 := attackKeyFor(t, keys, "ES256K")

	valid, err := CoseSign([]byte("payload"), ed.priv, CoseSignOptions{Algorithm: AlgEdDSA})
	if err != nil {
		t.Fatalf("CoseSign(EdDSA): got %v, want nil", err)
	}
	// go-cose refuses to marshal an empty signature, so build that wire form directly.
	emptySigBytes := attackRawCOSE(t, map[int64]any{1: int64(AlgEdDSA)}, []byte("payload"), nil)

	tampered := attackUnmarshalCOSE(t, valid)
	tampered.Signature = append([]byte(nil), tampered.Signature...)
	tampered.Signature[len(tampered.Signature)-1] ^= 0x01
	tamperedBytes := attackMarshalCOSE(t, tampered)

	noAlgBytes := attackRawCOSE(t, map[int64]any{}, []byte("payload"), []byte{0x01})
	zeroAlgBytes := attackRawCOSE(t, map[int64]any{1: int64(0)}, []byte("payload"), []byte{0x01})

	tests := []struct {
		name    string
		message []byte
		key     crypto.PublicKey
		opts    CoseVerifyOptions
		wantErr error
	}{
		{name: "empty input", message: nil, key: ed.pub, wantErr: ErrCoseMalformed},
		{name: "garbage CBOR", message: []byte{0x01, 0x02, 0x03}, key: ed.pub, wantErr: ErrCoseMalformed},
		{name: "missing alg protected header", message: noAlgBytes, key: ed.pub, wantErr: ErrCoseAlgMissing},
		{name: "alg zero is rejected", message: zeroAlgBytes, key: ed.pub, wantErr: ErrAlgMismatch},
		{name: "EdDSA empty signature", message: emptySigBytes, key: ed.pub, wantErr: ErrCoseMalformed},
		{name: "EdDSA tampered signature byte", message: tamperedBytes, key: ed.pub, wantErr: ErrCoseInvalidSig},
		{name: "ES256K empty signature", message: attackRawCOSE(t, map[int64]any{1: int64(AlgES256K)}, []byte("payload"), nil), key: k1.pub, wantErr: ErrCoseMalformed},
		{name: "caller alg pin mismatch", message: valid, key: ed.pub, opts: CoseVerifyOptions{Algorithm: AlgES256}, wantErr: ErrAlgMismatch},
		{name: "nil verifier key", message: valid, key: nil, wantErr: ErrUnsupportedAlg},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := CoseVerify(tt.message, tt.key, tt.opts)
			if got, want := errors.Is(err, tt.wantErr), true; got != want {
				t.Errorf("CoseVerify(%s): got error %v, want errors.Is(_, %v) = %v", tt.name, err, tt.wantErr, want)
			}
		})
	}
}

// TestAttackCOSEKeySubstitution verifies a valid COSE signature cannot be re-pointed at another key or payload.
func TestAttackCOSEKeySubstitution(t *testing.T) {
	t.Parallel()
	keys := roundTripKeys(t)
	ed := attackKeyFor(t, keys, "EdDSA")
	priv2, pub2, err := ed25519.GenerateKey()
	if err != nil {
		t.Fatalf("generate second Ed25519 key: got %v, want nil", err)
	}
	msgA, err := CoseSign([]byte("payload A"), ed.priv, CoseSignOptions{Algorithm: AlgEdDSA})
	if err != nil {
		t.Fatalf("CoseSign(payload A): got %v, want nil", err)
	}
	msgB, err := CoseSign([]byte("payload B"), priv2, CoseSignOptions{Algorithm: AlgEdDSA})
	if err != nil {
		t.Fatalf("CoseSign(payload B): got %v, want nil", err)
	}
	decodedA := attackUnmarshalCOSE(t, msgA)
	decodedB := attackUnmarshalCOSE(t, msgB)

	transplanted := *decodedA
	transplanted.Signature = append([]byte(nil), decodedB.Signature...)
	transplantedBytes := attackMarshalCOSE(t, &transplanted)

	mutatedPayload := *decodedA
	mutatedPayload.Payload = append([]byte(nil), decodedA.Payload...)
	mutatedPayload.Payload[0] ^= 0x01
	mutatedPayloadBytes := attackMarshalCOSE(t, &mutatedPayload)

	tests := []struct {
		name    string
		message []byte
		key     crypto.PublicKey
		wantErr error
	}{
		{name: "same algorithm substituted key", message: msgA, key: pub2, wantErr: ErrCoseInvalidSig},
		{name: "signature transplanted from other message", message: transplantedBytes, key: ed.pub, wantErr: ErrCoseInvalidSig},
		{name: "payload tampered under valid signature", message: mutatedPayloadBytes, key: ed.pub, wantErr: ErrCoseInvalidSig},
		{name: "cross algorithm substituted key", message: msgA, key: attackKeyFor(t, keys, "ES256K").pub, wantErr: ErrAlgMismatch},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := CoseVerify(tt.message, tt.key, CoseVerifyOptions{})
			if got, want := errors.Is(err, tt.wantErr), true; got != want {
				t.Errorf("CoseVerify(%s): got error %v, want errors.Is(_, %v) = %v", tt.name, err, tt.wantErr, want)
			}
		})
	}
}

// TestAttackCOSEHighSMalleability verifies high-s ECDSA COSE signatures are rejected as malleable.
func TestAttackCOSEHighSMalleability(t *testing.T) {
	t.Parallel()
	keys := roundTripKeys(t)
	algs := []signature.Algorithm{signature.AlgorithmES256, signature.AlgorithmES384, signature.AlgorithmES256K}

	for _, alg := range algs {
		alg := alg
		key := attackKeyFor(t, keys, alg.JOSE())
		message, err := CoseSign([]byte("payload"), key.priv, CoseSignOptions{Algorithm: alg.COSE()})
		if err != nil {
			t.Fatalf("CoseSign(%s): got %v, want nil", alg.JOSE(), err)
		}
		msg := attackUnmarshalCOSE(t, message)
		high := *msg
		high.Signature = attackHighSFixed(t, alg, msg.Signature)
		highBytes := attackMarshalCOSE(t, &high)
		flipped := *msg
		flipped.Signature = append([]byte(nil), msg.Signature...)
		flipped.Signature[len(flipped.Signature)-1] ^= 0x01
		flippedBytes := attackMarshalCOSE(t, &flipped)

		tests := []struct {
			name    string
			message []byte
		}{
			{name: "high_s_" + alg.JOSE(), message: highBytes},
			{name: "flipped_signature_" + alg.JOSE(), message: flippedBytes},
		}
		for _, tt := range tests {
			tt := tt
			t.Run(tt.name, func(t *testing.T) {
				_, err := CoseVerify(tt.message, key.pub, CoseVerifyOptions{})
				if got, want := errors.Is(err, ErrCoseInvalidSig), true; got != want {
					t.Errorf("CoseVerify(%s): got error %v, want errors.Is(_, %v) = %v", tt.name, err, ErrCoseInvalidSig, want)
				}
			})
		}
	}
}

// attackRawCOSE encodes an untagged COSE_Sign1 with the given protected header.
func attackRawCOSE(t *testing.T, protected map[int64]any, payload, signature []byte) []byte {
	t.Helper()
	protectedBytes, err := cbor.Marshal(protected)
	if err != nil {
		t.Fatalf("marshal COSE protected header: got %v, want nil", err)
	}
	raw, err := cbor.Marshal([]any{protectedBytes, map[int64]any{}, payload, signature})
	if err != nil {
		t.Fatalf("marshal raw COSE_Sign1: got %v, want nil", err)
	}
	return raw
}
