package webauthn

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/ed25519"
	"errors"
	"testing"
)

func TestVerifyRegistration(t *testing.T) {
	t.Parallel()

	p256Key := newP256Key(t)
	edPub, _ := newEd25519Key(t)
	p256COSE := coseKeyES256(t, &p256Key.PublicKey)
	edCOSE := coseKeyEdDSA(t, edPub)
	x, y := p256Coordinates(t, &p256Key.PublicKey)
	extraCOSE := marshalCOSEKey(t, map[int]any{1: 2, 3: -7, -1: 1, -2: x, -3: y, 2: []byte("key-id")})

	validClientData := func() []byte {
		return makeClientData(t, clientDataTypeCreate, testChallenge, testOrigin)
	}
	registrationAuthData := func(rpID string, flags byte, signCount uint32, coseKey []byte) []byte {
		return makeAuthData(rpID, flags, signCount, makeAttested(t, testCredentialID, coseKey))
	}

	type registrationCase struct {
		name    string
		build   func(t *testing.T) (RelyingParty, []byte, RegistrationResponse)
		wantErr error
		check   func(t *testing.T, cred *Credential)
	}

	cases := []registrationCase{
		{
			name: "valid ES256",
			build: func(t *testing.T) (RelyingParty, []byte, RegistrationResponse) {
				authData := registrationAuthData(testRP.ID, flagUserPresent|flagAttested, 7, p256COSE)
				return testRP, testChallenge, makeRegistration(t, validClientData(), authData)
			},
			check: func(t *testing.T, cred *Credential) {
				if !bytes.Equal(cred.ID, testCredentialID) {
					t.Fatalf("credential ID = %x, want %x", cred.ID, testCredentialID)
				}
				if cred.SignCount != 7 {
					t.Fatalf("credential sign count = %d, want %d", cred.SignCount, 7)
				}
				pub, ok := cred.PublicKey.(*ecdsa.PublicKey)
				if !ok {
					t.Fatalf("credential public key type = %T, want *ecdsa.PublicKey", cred.PublicKey)
				}
				if !pub.Equal(&p256Key.PublicKey) {
					t.Fatalf("credential public key = %v, want %v", pub, &p256Key.PublicKey)
				}
			},
		},
		{
			name: "valid ES256 with extra COSE parameters",
			build: func(t *testing.T) (RelyingParty, []byte, RegistrationResponse) {
				authData := registrationAuthData(testRP.ID, flagUserPresent|flagAttested, 0, extraCOSE)
				return testRP, testChallenge, makeRegistration(t, validClientData(), authData)
			},
			check: func(t *testing.T, cred *Credential) {
				pub, ok := cred.PublicKey.(*ecdsa.PublicKey)
				if !ok {
					t.Fatalf("credential public key type = %T, want *ecdsa.PublicKey", cred.PublicKey)
				}
				if !pub.Equal(&p256Key.PublicKey) {
					t.Fatalf("credential public key = %v, want %v", pub, &p256Key.PublicKey)
				}
			},
		},
		{
			name: "valid Ed25519",
			build: func(t *testing.T) (RelyingParty, []byte, RegistrationResponse) {
				authData := registrationAuthData(testRP.ID, flagUserPresent|flagAttested, 0, edCOSE)
				return testRP, testChallenge, makeRegistration(t, validClientData(), authData)
			},
			check: func(t *testing.T, cred *Credential) {
				if !bytes.Equal(cred.ID, testCredentialID) {
					t.Fatalf("credential ID = %x, want %x", cred.ID, testCredentialID)
				}
				if cred.SignCount != 0 {
					t.Fatalf("credential sign count = %d, want %d", cred.SignCount, 0)
				}
				pub, ok := cred.PublicKey.(ed25519.PublicKey)
				if !ok {
					t.Fatalf("credential public key type = %T, want ed25519.PublicKey", cred.PublicKey)
				}
				if !bytes.Equal(pub, edPub) {
					t.Fatalf("credential public key = %x, want %x", pub, edPub)
				}
			},
		},
		{
			name: "valid credential ID at max length",
			build: func(t *testing.T) (RelyingParty, []byte, RegistrationResponse) {
				maxID := bytes.Repeat([]byte{0x02}, maxCredentialIDLen)
				authData := makeAuthData(testRP.ID, flagUserPresent|flagAttested, 0, makeAttested(t, maxID, p256COSE))
				return testRP, testChallenge, makeRegistration(t, validClientData(), authData)
			},
			check: func(t *testing.T, cred *Credential) {
				if len(cred.ID) != maxCredentialIDLen {
					t.Fatalf("len(credential ID) = %d, want %d", len(cred.ID), maxCredentialIDLen)
				}
				wantID := bytes.Repeat([]byte{0x02}, maxCredentialIDLen)
				if !bytes.Equal(cred.ID, wantID) {
					t.Fatalf("credential ID = %x, want %x", cred.ID, wantID)
				}
			},
		},
		{
			name: "valid second allowed origin",
			build: func(t *testing.T) (RelyingParty, []byte, RegistrationResponse) {
				rp := RelyingParty{ID: testRP.ID, Origins: []string{"https://other.example", testOrigin}}
				authData := registrationAuthData(testRP.ID, flagUserPresent|flagAttested, 0, p256COSE)
				return rp, testChallenge, makeRegistration(t, validClientData(), authData)
			},
		},
		{
			name: "wrong challenge",
			build: func(t *testing.T) (RelyingParty, []byte, RegistrationResponse) {
				authData := registrationAuthData(testRP.ID, flagUserPresent|flagAttested, 0, p256COSE)
				clientDataJSON := makeClientData(t, clientDataTypeCreate, []byte("another-challenge"), testOrigin)
				return testRP, testChallenge, makeRegistration(t, clientDataJSON, authData)
			},
			wantErr: ErrChallengeMismatch,
		},
		{
			name: "wrong origin",
			build: func(t *testing.T) (RelyingParty, []byte, RegistrationResponse) {
				authData := registrationAuthData(testRP.ID, flagUserPresent|flagAttested, 0, p256COSE)
				clientDataJSON := makeClientData(t, clientDataTypeCreate, testChallenge, "https://evil.example")
				return testRP, testChallenge, makeRegistration(t, clientDataJSON, authData)
			},
			wantErr: ErrOrigin,
		},
		{
			name: "wrong RP ID hash",
			build: func(t *testing.T) (RelyingParty, []byte, RegistrationResponse) {
				authData := registrationAuthData("evil.example", flagUserPresent|flagAttested, 0, p256COSE)
				return testRP, testChallenge, makeRegistration(t, validClientData(), authData)
			},
			wantErr: ErrRPIDHash,
		},
		{
			name: "missing UP flag",
			build: func(t *testing.T) (RelyingParty, []byte, RegistrationResponse) {
				authData := registrationAuthData(testRP.ID, flagAttested, 0, p256COSE)
				return testRP, testChallenge, makeRegistration(t, validClientData(), authData)
			},
			wantErr: ErrUserNotPresent,
		},
		{
			name: "missing AT flag",
			build: func(t *testing.T) (RelyingParty, []byte, RegistrationResponse) {
				authData := registrationAuthData(testRP.ID, flagUserPresent, 0, p256COSE)
				return testRP, testChallenge, makeRegistration(t, validClientData(), authData)
			},
			wantErr: ErrMalformed,
		},
		{
			name: "wrong client data type",
			build: func(t *testing.T) (RelyingParty, []byte, RegistrationResponse) {
				authData := registrationAuthData(testRP.ID, flagUserPresent|flagAttested, 0, p256COSE)
				clientDataJSON := makeClientData(t, clientDataTypeGet, testChallenge, testOrigin)
				return testRP, testChallenge, makeRegistration(t, clientDataJSON, authData)
			},
			wantErr: ErrClientDataType,
		},
		{
			name: "malformed clientDataJSON",
			build: func(t *testing.T) (RelyingParty, []byte, RegistrationResponse) {
				authData := registrationAuthData(testRP.ID, flagUserPresent|flagAttested, 0, p256COSE)
				return testRP, testChallenge, makeRegistration(t, []byte("{"), authData)
			},
			wantErr: ErrMalformed,
		},
		{
			name: "empty challenge",
			build: func(t *testing.T) (RelyingParty, []byte, RegistrationResponse) {
				authData := registrationAuthData(testRP.ID, flagUserPresent|flagAttested, 0, p256COSE)
				clientDataJSON := makeClientData(t, clientDataTypeCreate, nil, testOrigin)
				return testRP, []byte{}, makeRegistration(t, clientDataJSON, authData)
			},
			wantErr: ErrMalformed,
		},
		{
			name: "empty relying party origins",
			build: func(t *testing.T) (RelyingParty, []byte, RegistrationResponse) {
				authData := registrationAuthData(testRP.ID, flagUserPresent|flagAttested, 0, p256COSE)
				return RelyingParty{ID: testRP.ID}, testChallenge, makeRegistration(t, validClientData(), authData)
			},
			wantErr: ErrMalformed,
		},
		{
			name: "malformed attestation CBOR",
			build: func(t *testing.T) (RelyingParty, []byte, RegistrationResponse) {
				return testRP, testChallenge, RegistrationResponse{
					ClientDataJSON:    validClientData(),
					AttestationObject: []byte{0xff},
				}
			},
			wantErr: ErrMalformed,
		},
		{
			name: "empty attestation object",
			build: func(t *testing.T) (RelyingParty, []byte, RegistrationResponse) {
				return testRP, testChallenge, RegistrationResponse{ClientDataJSON: validClientData()}
			},
			wantErr: ErrMalformed,
		},
		{
			name: "missing attStmt",
			build: func(t *testing.T) (RelyingParty, []byte, RegistrationResponse) {
				authData := registrationAuthData(testRP.ID, flagUserPresent|flagAttested, 0, p256COSE)
				return testRP, testChallenge, registrationWith(t, validClientData(), authData, "none", nil)
			},
			wantErr: ErrMalformed,
		},
		{
			name: "empty attestation format",
			build: func(t *testing.T) (RelyingParty, []byte, RegistrationResponse) {
				authData := registrationAuthData(testRP.ID, flagUserPresent|flagAttested, 0, p256COSE)
				return testRP, testChallenge, registrationWith(t, validClientData(), authData, "", map[string]any{})
			},
			wantErr: ErrMalformed,
		},
		{
			name: "attestation object trailing bytes",
			build: func(t *testing.T) (RelyingParty, []byte, RegistrationResponse) {
				authData := registrationAuthData(testRP.ID, flagUserPresent|flagAttested, 0, p256COSE)
				resp := makeRegistration(t, validClientData(), authData)
				resp.AttestationObject = append(resp.AttestationObject, 0x00)
				return testRP, testChallenge, resp
			},
			wantErr: ErrMalformed,
		},
		{
			name: "malformed authData short",
			build: func(t *testing.T) (RelyingParty, []byte, RegistrationResponse) {
				return testRP, testChallenge, makeRegistration(t, validClientData(), []byte{1, 2, 3})
			},
			wantErr: ErrMalformed,
		},
		{
			name: "truncated attested credential data",
			build: func(t *testing.T) (RelyingParty, []byte, RegistrationResponse) {
				authData := makeAuthData(testRP.ID, flagUserPresent|flagAttested, 0, []byte{1, 2, 3})
				return testRP, testChallenge, makeRegistration(t, validClientData(), authData)
			},
			wantErr: ErrMalformed,
		},
		{
			name: "credential ID length zero",
			build: func(t *testing.T) (RelyingParty, []byte, RegistrationResponse) {
				attested := make([]byte, aaguidSize+credentialIDLenSize)
				attested = append(attested, p256COSE...)
				authData := makeAuthData(testRP.ID, flagUserPresent|flagAttested, 0, attested)
				return testRP, testChallenge, makeRegistration(t, validClientData(), authData)
			},
			wantErr: ErrMalformed,
		},
		{
			name: "credential ID overrun",
			build: func(t *testing.T) (RelyingParty, []byte, RegistrationResponse) {
				attested := make([]byte, aaguidSize+credentialIDLenSize+100)
				attested[aaguidSize+1] = 200
				authData := makeAuthData(testRP.ID, flagUserPresent|flagAttested, 0, attested)
				return testRP, testChallenge, makeRegistration(t, validClientData(), authData)
			},
			wantErr: ErrMalformed,
		},
		{
			name: "credential ID too long",
			build: func(t *testing.T) (RelyingParty, []byte, RegistrationResponse) {
				attested := makeAttested(t, bytes.Repeat([]byte{0x01}, maxCredentialIDLen+1), p256COSE)
				authData := makeAuthData(testRP.ID, flagUserPresent|flagAttested, 0, attested)
				return testRP, testChallenge, makeRegistration(t, validClientData(), authData)
			},
			wantErr: ErrMalformed,
		},
		{
			name: "empty COSE key",
			build: func(t *testing.T) (RelyingParty, []byte, RegistrationResponse) {
				attested := makeAttested(t, testCredentialID, nil)
				authData := makeAuthData(testRP.ID, flagUserPresent|flagAttested, 0, attested)
				return testRP, testChallenge, makeRegistration(t, validClientData(), authData)
			},
			wantErr: ErrMalformed,
		},
		{
			name: "malformed COSE key CBOR",
			build: func(t *testing.T) (RelyingParty, []byte, RegistrationResponse) {
				authData := registrationAuthData(testRP.ID, flagUserPresent|flagAttested, 0, []byte{0xff})
				return testRP, testChallenge, makeRegistration(t, validClientData(), authData)
			},
			wantErr: ErrMalformed,
		},
		{
			name: "COSE key missing algorithm",
			build: func(t *testing.T) (RelyingParty, []byte, RegistrationResponse) {
				coseKey := marshalCOSEKey(t, map[int]any{1: 2, -1: 1, -2: x, -3: y})
				authData := registrationAuthData(testRP.ID, flagUserPresent|flagAttested, 0, coseKey)
				return testRP, testChallenge, makeRegistration(t, validClientData(), authData)
			},
			wantErr: ErrMalformed,
		},
		{
			name: "COSE P-256 coordinate length wrong",
			build: func(t *testing.T) (RelyingParty, []byte, RegistrationResponse) {
				coseKey := marshalCOSEKey(t, map[int]any{1: 2, 3: -7, -1: 1, -2: x[:31], -3: y})
				authData := registrationAuthData(testRP.ID, flagUserPresent|flagAttested, 0, coseKey)
				return testRP, testChallenge, makeRegistration(t, validClientData(), authData)
			},
			wantErr: ErrMalformed,
		},
		{
			name: "COSE P-256 point off curve",
			build: func(t *testing.T) (RelyingParty, []byte, RegistrationResponse) {
				offCurve := bytes.Repeat([]byte{0x01}, p256CoordinateSize)
				coseKey := marshalCOSEKey(t, map[int]any{1: 2, 3: -7, -1: 1, -2: offCurve, -3: offCurve})
				authData := registrationAuthData(testRP.ID, flagUserPresent|flagAttested, 0, coseKey)
				return testRP, testChallenge, makeRegistration(t, validClientData(), authData)
			},
			wantErr: ErrMalformed,
		},
		{
			name: "COSE Ed25519 key length wrong",
			build: func(t *testing.T) (RelyingParty, []byte, RegistrationResponse) {
				coseKey := marshalCOSEKey(t, map[int]any{1: 1, 3: -8, -1: 6, -2: make([]byte, 16)})
				authData := registrationAuthData(testRP.ID, flagUserPresent|flagAttested, 0, coseKey)
				return testRP, testChallenge, makeRegistration(t, validClientData(), authData)
			},
			wantErr: ErrMalformed,
		},
		{
			name: "COSE key trailing bytes",
			build: func(t *testing.T) (RelyingParty, []byte, RegistrationResponse) {
				coseKey := append(append([]byte{}, p256COSE...), 0x00)
				authData := registrationAuthData(testRP.ID, flagUserPresent|flagAttested, 0, coseKey)
				return testRP, testChallenge, makeRegistration(t, validClientData(), authData)
			},
			wantErr: ErrMalformed,
		},
		{
			name: "unsupported kty RSA",
			build: func(t *testing.T) (RelyingParty, []byte, RegistrationResponse) {
				coseKey := marshalCOSEKey(t, map[int]any{1: 3, 3: -257})
				authData := registrationAuthData(testRP.ID, flagUserPresent|flagAttested, 0, coseKey)
				return testRP, testChallenge, makeRegistration(t, validClientData(), authData)
			},
			wantErr: ErrUnsupportedAlgorithm,
		},
		{
			name: "unsupported curve P-384",
			build: func(t *testing.T) (RelyingParty, []byte, RegistrationResponse) {
				coseKey := marshalCOSEKey(t, map[int]any{1: 2, 3: -7, -1: 2, -2: make([]byte, 48), -3: make([]byte, 48)})
				authData := registrationAuthData(testRP.ID, flagUserPresent|flagAttested, 0, coseKey)
				return testRP, testChallenge, makeRegistration(t, validClientData(), authData)
			},
			wantErr: ErrUnsupportedAlgorithm,
		},
		{
			name: "unsupported algorithm mismatch",
			build: func(t *testing.T) (RelyingParty, []byte, RegistrationResponse) {
				coseKey := marshalCOSEKey(t, map[int]any{1: 2, 3: -8, -1: 1, -2: x, -3: y})
				authData := registrationAuthData(testRP.ID, flagUserPresent|flagAttested, 0, coseKey)
				return testRP, testChallenge, makeRegistration(t, validClientData(), authData)
			},
			wantErr: ErrUnsupportedAlgorithm,
		},
		{
			name: "unsupported OKP curve X25519",
			build: func(t *testing.T) (RelyingParty, []byte, RegistrationResponse) {
				coseKey := marshalCOSEKey(t, map[int]any{1: 1, 3: -8, -1: 4, -2: make([]byte, p256CoordinateSize)})
				authData := registrationAuthData(testRP.ID, flagUserPresent|flagAttested, 0, coseKey)
				return testRP, testChallenge, makeRegistration(t, validClientData(), authData)
			},
			wantErr: ErrUnsupportedAlgorithm,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			rp, challenge, resp := tc.build(t)
			got, err := VerifyRegistration(rp, challenge, resp)
			if tc.wantErr != nil {
				if !errors.Is(err, tc.wantErr) {
					t.Fatalf("VerifyRegistration() error = %v, want %v", err, tc.wantErr)
				}
				if got != nil {
					t.Fatalf("VerifyRegistration() credential = %v, want nil on error", got)
				}
				return
			}
			if err != nil {
				t.Fatalf("VerifyRegistration() error = %v, want nil", err)
			}
			if got == nil {
				t.Fatalf("VerifyRegistration() credential = nil, want non-nil")
			}
			if tc.check != nil {
				tc.check(t, got)
			}
		})
	}
}
