package webauthn

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"errors"
	"testing"
)

func TestRegistrationAssertionRoundTrip(t *testing.T) {
	t.Parallel()

	p256Key := newP256Key(t)
	edPub, edPriv := newEd25519Key(t)

	cases := []struct {
		name     string
		coseKey  []byte
		signer   func(message []byte) []byte
		checkKey func(t *testing.T, publicKey crypto.PublicKey)
	}{
		{
			name:    "ES256",
			coseKey: coseKeyES256(t, &p256Key.PublicKey),
			signer:  func(message []byte) []byte { return signES256(t, p256Key, message) },
			checkKey: func(t *testing.T, publicKey crypto.PublicKey) {
				got, ok := publicKey.(*ecdsa.PublicKey)
				if !ok {
					t.Fatalf("credential public key type = %T, want *ecdsa.PublicKey", publicKey)
				}
				if !got.Equal(&p256Key.PublicKey) {
					t.Fatalf("credential public key = %v, want %v", got, &p256Key.PublicKey)
				}
			},
		},
		{
			name:    "Ed25519",
			coseKey: coseKeyEdDSA(t, edPub),
			signer:  func(message []byte) []byte { return signEd25519(t, edPriv, message) },
			checkKey: func(t *testing.T, publicKey crypto.PublicKey) {
				got, ok := publicKey.(ed25519.PublicKey)
				if !ok {
					t.Fatalf("credential public key type = %T, want ed25519.PublicKey", publicKey)
				}
				if !bytes.Equal(got, edPub) {
					t.Fatalf("credential public key = %x, want %x", got, edPub)
				}
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			authData := makeAuthData(testRP.ID, flagUserPresent|flagAttested, 0, makeAttested(t, testCredentialID, tc.coseKey))
			clientDataJSON := makeClientData(t, clientDataTypeCreate, testChallenge, testOrigin)
			cred, err := VerifyRegistration(testRP, testChallenge, makeRegistration(t, clientDataJSON, authData))
			if err != nil {
				t.Fatalf("VerifyRegistration() error = %v, want nil", err)
			}
			if !bytes.Equal(cred.ID, testCredentialID) {
				t.Fatalf("credential ID = %x, want %x", cred.ID, testCredentialID)
			}
			if cred.SignCount != 0 {
				t.Fatalf("credential sign count = %d, want 0", cred.SignCount)
			}
			tc.checkKey(t, cred.PublicKey)

			first := signedAssertion(t, tc.signer, 1)
			count, err := VerifyAssertion(testRP, testChallenge, cred, first)
			if err != nil {
				t.Fatalf("VerifyAssertion() error = %v, want nil", err)
			}
			if count != 1 {
				t.Fatalf("VerifyAssertion() sign count = %d, want 1", count)
			}
			cred.SignCount = count

			if _, err := VerifyAssertion(testRP, testChallenge, cred, first); !errors.Is(err, ErrSignCount) {
				t.Fatalf("VerifyAssertion() replay error = %v, want %v", err, ErrSignCount)
			}

			second := signedAssertion(t, tc.signer, 2)
			count, err = VerifyAssertion(testRP, testChallenge, cred, second)
			if err != nil {
				t.Fatalf("VerifyAssertion() error = %v, want nil", err)
			}
			if count != 2 {
				t.Fatalf("VerifyAssertion() sign count = %d, want 2", count)
			}
		})
	}
}
