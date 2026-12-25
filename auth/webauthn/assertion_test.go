package webauthn

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"errors"
	"math"
	"testing"
)

func TestVerifyAssertion(t *testing.T) {
	t.Parallel()

	p256Key := newP256Key(t)
	otherP256Key := newP256Key(t)
	edPub, edPriv := newEd25519Key(t)
	cred := &Credential{ID: testCredentialID, PublicKey: &p256Key.PublicKey, SignCount: 3}
	edCred := &Credential{ID: testCredentialID, PublicKey: edPub, SignCount: 3}

	type assertionCase struct {
		name      string
		build     func(t *testing.T) (RelyingParty, []byte, *Credential, AssertionResponse)
		wantErr   error
		wantCount uint32
	}

	cases := []assertionCase{
		{
			name: "valid ES256",
			build: func(t *testing.T) (RelyingParty, []byte, *Credential, AssertionResponse) {
				resp := rawES256Assertion(t, p256Key, testChallenge, testRP.ID, testOrigin, flagUserPresent, 4)
				return testRP, testChallenge, cred, resp
			},
			wantCount: 4,
		},
		{
			name: "valid Ed25519",
			build: func(t *testing.T) (RelyingParty, []byte, *Credential, AssertionResponse) {
				resp := rawEd25519Assertion(t, edPriv, testChallenge, testRP.ID, testOrigin, flagUserPresent, 4)
				return testRP, testChallenge, edCred, resp
			},
			wantCount: 4,
		},
		{
			name: "wrong challenge",
			build: func(t *testing.T) (RelyingParty, []byte, *Credential, AssertionResponse) {
				resp := rawES256Assertion(t, p256Key, []byte("another-challenge"), testRP.ID, testOrigin, flagUserPresent, 4)
				return testRP, testChallenge, cred, resp
			},
			wantErr: ErrChallengeMismatch,
		},
		{
			name: "wrong origin",
			build: func(t *testing.T) (RelyingParty, []byte, *Credential, AssertionResponse) {
				resp := rawES256Assertion(t, p256Key, testChallenge, testRP.ID, "https://evil.example", flagUserPresent, 4)
				return testRP, testChallenge, cred, resp
			},
			wantErr: ErrOrigin,
		},
		{
			name: "wrong RP ID hash",
			build: func(t *testing.T) (RelyingParty, []byte, *Credential, AssertionResponse) {
				resp := rawES256Assertion(t, p256Key, testChallenge, "evil.example", testOrigin, flagUserPresent, 4)
				return testRP, testChallenge, cred, resp
			},
			wantErr: ErrRPIDHash,
		},
		{
			name: "missing UP flag",
			build: func(t *testing.T) (RelyingParty, []byte, *Credential, AssertionResponse) {
				resp := rawES256Assertion(t, p256Key, testChallenge, testRP.ID, testOrigin, 0, 4)
				return testRP, testChallenge, cred, resp
			},
			wantErr: ErrUserNotPresent,
		},
		{
			name: "wrong client data type",
			build: func(t *testing.T) (RelyingParty, []byte, *Credential, AssertionResponse) {
				clientDataJSON := makeClientData(t, clientDataTypeCreate, testChallenge, testOrigin)
				authData := makeAuthData(testRP.ID, flagUserPresent, 4, nil)
				resp := assertionFor(t, clientDataJSON, authData, func(message []byte) []byte {
					return signES256(t, p256Key, message)
				})
				return testRP, testChallenge, cred, resp
			},
			wantErr: ErrClientDataType,
		},
		{
			name: "malformed clientDataJSON",
			build: func(t *testing.T) (RelyingParty, []byte, *Credential, AssertionResponse) {
				authData := makeAuthData(testRP.ID, flagUserPresent, 4, nil)
				resp := assertionFor(t, []byte("{"), authData, func(message []byte) []byte {
					return signES256(t, p256Key, message)
				})
				return testRP, testChallenge, cred, resp
			},
			wantErr: ErrMalformed,
		},
		{
			name: "malformed authData short",
			build: func(t *testing.T) (RelyingParty, []byte, *Credential, AssertionResponse) {
				clientDataJSON := makeClientData(t, clientDataTypeGet, testChallenge, testOrigin)
				resp := assertionFor(t, clientDataJSON, []byte{1, 2, 3}, func(message []byte) []byte {
					return signES256(t, p256Key, message)
				})
				return testRP, testChallenge, cred, resp
			},
			wantErr: ErrMalformed,
		},
		{
			name: "empty challenge",
			build: func(t *testing.T) (RelyingParty, []byte, *Credential, AssertionResponse) {
				resp := rawES256Assertion(t, p256Key, nil, testRP.ID, testOrigin, flagUserPresent, 4)
				return testRP, []byte{}, cred, resp
			},
			wantErr: ErrMalformed,
		},
		{
			name: "tampered signature",
			build: func(t *testing.T) (RelyingParty, []byte, *Credential, AssertionResponse) {
				resp := rawES256Assertion(t, p256Key, testChallenge, testRP.ID, testOrigin, flagUserPresent, 4)
				resp.Signature[0] ^= 0xff
				return testRP, testChallenge, cred, resp
			},
			wantErr: ErrSignature,
		},
		{
			name: "invalid DER signature",
			build: func(t *testing.T) (RelyingParty, []byte, *Credential, AssertionResponse) {
				resp := rawES256Assertion(t, p256Key, testChallenge, testRP.ID, testOrigin, flagUserPresent, 4)
				resp.Signature = []byte{0x30, 0x00}
				return testRP, testChallenge, cred, resp
			},
			wantErr: ErrSignature,
		},
		{
			name: "signed by different key",
			build: func(t *testing.T) (RelyingParty, []byte, *Credential, AssertionResponse) {
				resp := rawES256Assertion(t, otherP256Key, testChallenge, testRP.ID, testOrigin, flagUserPresent, 4)
				return testRP, testChallenge, cred, resp
			},
			wantErr: ErrSignature,
		},
		{
			name: "tampered authData",
			build: func(t *testing.T) (RelyingParty, []byte, *Credential, AssertionResponse) {
				resp := rawES256Assertion(t, p256Key, testChallenge, testRP.ID, testOrigin, flagUserPresent, 4)
				resp.AuthenticatorData[36] ^= 0x01
				return testRP, testChallenge, cred, resp
			},
			wantErr: ErrSignature,
		},
		{
			name: "tampered Ed25519 signature",
			build: func(t *testing.T) (RelyingParty, []byte, *Credential, AssertionResponse) {
				resp := rawEd25519Assertion(t, edPriv, testChallenge, testRP.ID, testOrigin, flagUserPresent, 4)
				resp.Signature[0] ^= 0xff
				return testRP, testChallenge, edCred, resp
			},
			wantErr: ErrSignature,
		},
		{
			name: "unsupported ECDSA curve",
			build: func(t *testing.T) (RelyingParty, []byte, *Credential, AssertionResponse) {
				badCred := &Credential{ID: testCredentialID, PublicKey: &ecdsa.PublicKey{Curve: elliptic.P384()}, SignCount: 3}
				resp := rawES256Assertion(t, p256Key, testChallenge, testRP.ID, testOrigin, flagUserPresent, 4)
				return testRP, testChallenge, badCred, resp
			},
			wantErr: ErrUnsupportedAlgorithm,
		},
		{
			name: "unsupported public key type",
			build: func(t *testing.T) (RelyingParty, []byte, *Credential, AssertionResponse) {
				badCred := &Credential{ID: testCredentialID, PublicKey: "not-a-key", SignCount: 3}
				resp := rawES256Assertion(t, p256Key, testChallenge, testRP.ID, testOrigin, flagUserPresent, 4)
				return testRP, testChallenge, badCred, resp
			},
			wantErr: ErrUnsupportedAlgorithm,
		},
		{
			name: "typed nil ECDSA public key",
			build: func(t *testing.T) (RelyingParty, []byte, *Credential, AssertionResponse) {
				badCred := &Credential{ID: testCredentialID, PublicKey: (*ecdsa.PublicKey)(nil), SignCount: 3}
				resp := rawES256Assertion(t, p256Key, testChallenge, testRP.ID, testOrigin, flagUserPresent, 4)
				return testRP, testChallenge, badCred, resp
			},
			wantErr: ErrMalformed,
		},
		{
			name: "Ed25519 public key wrong length",
			build: func(t *testing.T) (RelyingParty, []byte, *Credential, AssertionResponse) {
				badCred := &Credential{ID: testCredentialID, PublicKey: ed25519.PublicKey([]byte("short")), SignCount: 3}
				resp := rawEd25519Assertion(t, edPriv, testChallenge, testRP.ID, testOrigin, flagUserPresent, 4)
				return testRP, testChallenge, badCred, resp
			},
			wantErr: ErrMalformed,
		},
		{
			name: "nil credential",
			build: func(t *testing.T) (RelyingParty, []byte, *Credential, AssertionResponse) {
				resp := rawES256Assertion(t, p256Key, testChallenge, testRP.ID, testOrigin, flagUserPresent, 4)
				return testRP, testChallenge, nil, resp
			},
			wantErr: ErrMalformed,
		},
		{
			name: "nil public key",
			build: func(t *testing.T) (RelyingParty, []byte, *Credential, AssertionResponse) {
				badCred := &Credential{ID: testCredentialID, SignCount: 3}
				resp := rawES256Assertion(t, p256Key, testChallenge, testRP.ID, testOrigin, flagUserPresent, 4)
				return testRP, testChallenge, badCred, resp
			},
			wantErr: ErrMalformed,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			rp, challenge, c, resp := tc.build(t)
			got, err := VerifyAssertion(rp, challenge, c, resp)
			if tc.wantErr != nil {
				if !errors.Is(err, tc.wantErr) {
					t.Fatalf("VerifyAssertion() error = %v, want %v", err, tc.wantErr)
				}
				if got != 0 {
					t.Fatalf("VerifyAssertion() sign count = %d, want 0 on error", got)
				}
				return
			}
			if err != nil {
				t.Fatalf("VerifyAssertion() error = %v, want nil", err)
			}
			if got != tc.wantCount {
				t.Fatalf("VerifyAssertion() sign count = %d, want %d", got, tc.wantCount)
			}
		})
	}
}

func TestVerifyAssertionSignCount(t *testing.T) {
	t.Parallel()

	key := newP256Key(t)
	cases := []struct {
		name      string
		stored    uint32
		next      uint32
		wantErr   error
		wantCount uint32
	}{
		{name: "zero stored and zero next accepted", stored: 0, next: 0, wantCount: 0},
		{name: "zero stored and one next accepted", stored: 0, next: 1, wantCount: 1},
		{name: "increasing accepted", stored: 4, next: 5, wantCount: 5},
		{name: "max value accepted", stored: math.MaxUint32 - 1, next: math.MaxUint32, wantCount: math.MaxUint32},
		{name: "equal nonzero rejected", stored: 4, next: 4, wantErr: ErrSignCount},
		{name: "rollback rejected", stored: 5, next: 4, wantErr: ErrSignCount},
		{name: "nonzero stored with zero next rejected", stored: 1, next: 0, wantErr: ErrSignCount},
		{name: "max value repeated rejected", stored: math.MaxUint32, next: math.MaxUint32, wantErr: ErrSignCount},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			cred := &Credential{ID: testCredentialID, PublicKey: &key.PublicKey, SignCount: tc.stored}
			resp := rawES256Assertion(t, key, testChallenge, testRP.ID, testOrigin, flagUserPresent, tc.next)
			got, err := VerifyAssertion(testRP, testChallenge, cred, resp)
			if tc.wantErr != nil {
				if !errors.Is(err, tc.wantErr) {
					t.Fatalf("VerifyAssertion() error = %v, want %v", err, tc.wantErr)
				}
				if got != 0 {
					t.Fatalf("VerifyAssertion() sign count = %d, want 0 on error", got)
				}
				return
			}
			if err != nil {
				t.Fatalf("VerifyAssertion() error = %v, want nil", err)
			}
			if got != tc.wantCount {
				t.Fatalf("VerifyAssertion() sign count = %d, want %d", got, tc.wantCount)
			}
		})
	}
}
