package webauthn

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"testing"

	"github.com/fxamacker/cbor/v2"
)

var (
	testRP           = RelyingParty{ID: "example.com", Origins: []string{"https://example.com"}}
	testOrigin       = "https://example.com"
	testCredentialID = []byte("credential-id-0001")
	testChallenge    = []byte("0123456789abcdef0123456789abcdef")
)

func newP256Key(t *testing.T) *ecdsa.PrivateKey {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("ecdsa.GenerateKey() error = %v, want nil", err)
	}
	return priv
}

func newEd25519Key(t *testing.T) (ed25519.PublicKey, ed25519.PrivateKey) {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("ed25519.GenerateKey() error = %v, want nil", err)
	}
	return pub, priv
}

func makeClientData(t *testing.T, typ string, challenge []byte, origin string) []byte {
	t.Helper()
	raw, err := json.Marshal(struct {
		Type      string `json:"type"`
		Challenge string `json:"challenge"`
		Origin    string `json:"origin"`
	}{
		Type:      typ,
		Challenge: base64.RawURLEncoding.EncodeToString(challenge),
		Origin:    origin,
	})
	if err != nil {
		t.Fatalf("json.Marshal(clientDataJSON) error = %v, want nil", err)
	}
	return raw
}

func makeAuthData(rpID string, flags byte, signCount uint32, attested []byte) []byte {
	rpIDHash := sha256.Sum256([]byte(rpID))
	out := make([]byte, 0, authDataHeaderSize+len(attested))
	out = append(out, rpIDHash[:]...)
	out = append(out, flags)
	var count [4]byte
	binary.BigEndian.PutUint32(count[:], signCount)
	out = append(out, count[:]...)
	return append(out, attested...)
}

func makeAttested(t *testing.T, credID, coseKey []byte) []byte {
	t.Helper()
	aaguid := make([]byte, aaguidSize)
	for i := range aaguid {
		aaguid[i] = byte(i + 1)
	}
	out := make([]byte, 0, len(aaguid)+credentialIDLenSize+len(credID)+len(coseKey))
	out = append(out, aaguid...)
	var idLen [credentialIDLenSize]byte
	binary.BigEndian.PutUint16(idLen[:], uint16(len(credID)))
	out = append(out, idLen[:]...)
	out = append(out, credID...)
	return append(out, coseKey...)
}

func p256Coordinates(t *testing.T, pub *ecdsa.PublicKey) ([]byte, []byte) {
	t.Helper()
	raw, err := pub.Bytes()
	if err != nil {
		t.Fatalf("ecdsa.PublicKey.Bytes() error = %v, want nil", err)
	}
	if len(raw) != 1+2*p256CoordinateSize {
		t.Fatalf("len(ecdsa.PublicKey.Bytes()) = %d, want %d", len(raw), 1+2*p256CoordinateSize)
	}
	return raw[1 : 1+p256CoordinateSize], raw[1+p256CoordinateSize:]
}

func coseKeyES256(t *testing.T, pub *ecdsa.PublicKey) []byte {
	t.Helper()
	x, y := p256Coordinates(t, pub)
	return marshalCOSEKey(t, map[int]any{1: 2, 3: -7, -1: 1, -2: x, -3: y})
}

func coseKeyEdDSA(t *testing.T, pub ed25519.PublicKey) []byte {
	t.Helper()
	return marshalCOSEKey(t, map[int]any{1: 1, 3: -8, -1: 6, -2: []byte(pub)})
}

func marshalCOSEKey(t *testing.T, key map[int]any) []byte {
	t.Helper()
	raw, err := cbor.Marshal(key)
	if err != nil {
		t.Fatalf("cbor.Marshal(COSE key) error = %v, want nil", err)
	}
	return raw
}

func makeRegistration(t *testing.T, clientDataJSON, authData []byte) RegistrationResponse {
	t.Helper()
	return registrationWith(t, clientDataJSON, authData, "none", map[string]any{})
}

func registrationWith(t *testing.T, clientDataJSON, authData []byte, format string, attStmt map[string]any) RegistrationResponse {
	t.Helper()
	attestation, err := cbor.Marshal(map[string]any{
		"fmt":      format,
		"authData": authData,
		"attStmt":  attStmt,
	})
	if err != nil {
		t.Fatalf("cbor.Marshal(attestation object) error = %v, want nil", err)
	}
	return RegistrationResponse{ClientDataJSON: clientDataJSON, AttestationObject: attestation}
}

func signES256(t *testing.T, priv *ecdsa.PrivateKey, message []byte) []byte {
	t.Helper()
	digest := sha256.Sum256(message)
	sig, err := ecdsa.SignASN1(rand.Reader, priv, digest[:])
	if err != nil {
		t.Fatalf("ecdsa.SignASN1() error = %v, want nil", err)
	}
	return sig
}

func signEd25519(t *testing.T, priv ed25519.PrivateKey, message []byte) []byte {
	t.Helper()
	return ed25519.Sign(priv, message)
}

func assertionFor(t *testing.T, clientDataJSON, authData []byte, sign func([]byte) []byte) AssertionResponse {
	t.Helper()
	clientHash := sha256.Sum256(clientDataJSON)
	message := make([]byte, 0, len(authData)+len(clientHash))
	message = append(message, authData...)
	message = append(message, clientHash[:]...)
	return AssertionResponse{ClientDataJSON: clientDataJSON, AuthenticatorData: authData, Signature: sign(message)}
}

func rawES256Assertion(t *testing.T, priv *ecdsa.PrivateKey, challenge []byte, rpIDHashID, origin string, flags byte, signCount uint32) AssertionResponse {
	t.Helper()
	clientDataJSON := makeClientData(t, clientDataTypeGet, challenge, origin)
	authData := makeAuthData(rpIDHashID, flags, signCount, nil)
	return assertionFor(t, clientDataJSON, authData, func(message []byte) []byte {
		return signES256(t, priv, message)
	})
}

func rawEd25519Assertion(t *testing.T, priv ed25519.PrivateKey, challenge []byte, rpIDHashID, origin string, flags byte, signCount uint32) AssertionResponse {
	t.Helper()
	clientDataJSON := makeClientData(t, clientDataTypeGet, challenge, origin)
	authData := makeAuthData(rpIDHashID, flags, signCount, nil)
	return assertionFor(t, clientDataJSON, authData, func(message []byte) []byte {
		return signEd25519(t, priv, message)
	})
}

func signedAssertion(t *testing.T, signer func([]byte) []byte, signCount uint32) AssertionResponse {
	t.Helper()
	clientDataJSON := makeClientData(t, clientDataTypeGet, testChallenge, testOrigin)
	authData := makeAuthData(testRP.ID, flagUserPresent, signCount, nil)
	return assertionFor(t, clientDataJSON, authData, signer)
}
