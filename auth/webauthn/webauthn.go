// Package webauthn verifies WebAuthn Level 2 passkey registration and assertion ceremonies.
package webauthn

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"

	"github.com/bperin/trust/crypto/rand"
	"github.com/fxamacker/cbor/v2"
)

const (
	challengeSize = 32

	flagUserPresent byte = 0x01
	flagAttested    byte = 0x40

	authDataHeaderSize  = 37
	aaguidSize          = 16
	credentialIDLenSize = 2
	maxCredentialIDLen  = 1023

	clientDataTypeCreate = "webauthn.create"
	clientDataTypeGet    = "webauthn.get"
)

// Sentinel errors returned by the verification functions.
var (
	ErrMalformed            = errors.New("webauthn: malformed input")
	ErrClientDataType       = errors.New("webauthn: unexpected client data type")
	ErrChallengeMismatch    = errors.New("webauthn: challenge mismatch")
	ErrOrigin               = errors.New("webauthn: origin not allowed")
	ErrRPIDHash             = errors.New("webauthn: RP ID hash mismatch")
	ErrUserNotPresent       = errors.New("webauthn: user not present")
	ErrUnsupportedAlgorithm = errors.New("webauthn: unsupported algorithm")
	ErrSignature            = errors.New("webauthn: signature verification failed")
	ErrSignCount            = errors.New("webauthn: sign count rollback")
)

// RelyingParty identifies the relying party by RP ID and allowed origins.
type RelyingParty struct {
	ID      string
	Origins []string
}

// Credential is a verified WebAuthn credential and its last seen sign count.
type Credential struct {
	ID        []byte
	PublicKey crypto.PublicKey
	SignCount uint32
}

// RegistrationResponse is the authenticator response to a registration ceremony.
type RegistrationResponse struct {
	ClientDataJSON    []byte
	AttestationObject []byte
}

// AssertionResponse is the authenticator response to an assertion ceremony.
type AssertionResponse struct {
	ClientDataJSON    []byte
	AuthenticatorData []byte
	Signature         []byte
}

// NewChallenge returns a 32-byte cryptographically random challenge.
func NewChallenge() ([]byte, error) {
	challenge, err := rand.Bytes(challengeSize)
	if err != nil {
		return nil, fmt.Errorf("webauthn: generate challenge: %w", err)
	}
	return challenge, nil
}

// VerifyRegistration validates a registration ceremony and returns the attested credential without verifying attestation statements.
func VerifyRegistration(rp RelyingParty, challenge []byte, resp RegistrationResponse) (*Credential, error) {
	if err := checkVerificationInputs(rp, challenge); err != nil {
		return nil, err
	}
	if err := verifyClientData(rp, challenge, resp.ClientDataJSON, clientDataTypeCreate); err != nil {
		return nil, err
	}
	var att attestationObject
	if err := cbor.Unmarshal(resp.AttestationObject, &att); err != nil {
		return nil, fmt.Errorf("%w: attestation object: %v", ErrMalformed, err)
	}
	if att.Format == "" || len(att.AuthData) == 0 || att.AttStmt == nil {
		return nil, fmt.Errorf("%w: attestation object missing fmt, authData, or attStmt", ErrMalformed)
	}
	signCount, err := parseAuthDataHeader(rp.ID, att.AuthData)
	if err != nil {
		return nil, err
	}
	credentialID, coseKey, err := parseAttestedCredentialData(att.AuthData)
	if err != nil {
		return nil, err
	}
	publicKey, err := parseCOSEPublicKey(coseKey)
	if err != nil {
		return nil, err
	}
	return &Credential{ID: credentialID, PublicKey: publicKey, SignCount: signCount}, nil
}

// VerifyAssertion validates an assertion signature and returns the new sign count.
func VerifyAssertion(rp RelyingParty, challenge []byte, cred *Credential, resp AssertionResponse) (uint32, error) {
	if err := checkVerificationInputs(rp, challenge); err != nil {
		return 0, err
	}
	if cred == nil || cred.PublicKey == nil {
		return 0, fmt.Errorf("%w: credential or public key is nil", ErrMalformed)
	}
	if err := verifyClientData(rp, challenge, resp.ClientDataJSON, clientDataTypeGet); err != nil {
		return 0, err
	}
	signCount, err := parseAuthDataHeader(rp.ID, resp.AuthenticatorData)
	if err != nil {
		return 0, err
	}
	if err := verifyAssertionSignature(cred.PublicKey, resp.AuthenticatorData, resp.ClientDataJSON, resp.Signature); err != nil {
		return 0, err
	}
	if err := checkSignCount(cred.SignCount, signCount); err != nil {
		return 0, err
	}
	return signCount, nil
}

func checkVerificationInputs(rp RelyingParty, challenge []byte) error {
	if rp.ID == "" || len(rp.Origins) == 0 {
		return fmt.Errorf("%w: relying party requires ID and origins", ErrMalformed)
	}
	if len(challenge) == 0 {
		return fmt.Errorf("%w: empty challenge", ErrMalformed)
	}
	return nil
}

type attestationObject struct {
	Format   string                     `cbor:"fmt"`
	AuthData []byte                     `cbor:"authData"`
	AttStmt  map[string]cbor.RawMessage `cbor:"attStmt"`
}

type clientDataFields struct {
	Type      string `json:"type"`
	Challenge string `json:"challenge"`
	Origin    string `json:"origin"`
}

func verifyClientData(rp RelyingParty, challenge, raw []byte, wantType string) error {
	var cd clientDataFields
	if err := json.Unmarshal(raw, &cd); err != nil {
		return fmt.Errorf("%w: clientDataJSON: %v", ErrMalformed, err)
	}
	if cd.Type != wantType {
		return fmt.Errorf("%w: got %q, want %q", ErrClientDataType, cd.Type, wantType)
	}
	wantChallenge := base64.RawURLEncoding.EncodeToString(challenge)
	if subtle.ConstantTimeCompare([]byte(cd.Challenge), []byte(wantChallenge)) != 1 {
		return ErrChallengeMismatch
	}
	for _, origin := range rp.Origins {
		if origin != "" && subtle.ConstantTimeCompare([]byte(cd.Origin), []byte(origin)) == 1 {
			return nil
		}
	}
	return fmt.Errorf("%w: %q", ErrOrigin, cd.Origin)
}

func parseAuthDataHeader(rpID string, raw []byte) (uint32, error) {
	if len(raw) < authDataHeaderSize {
		return 0, fmt.Errorf("%w: authenticator data is %d bytes, want at least %d", ErrMalformed, len(raw), authDataHeaderSize)
	}
	wantHash := sha256.Sum256([]byte(rpID))
	if subtle.ConstantTimeCompare(raw[:32], wantHash[:]) != 1 {
		return 0, ErrRPIDHash
	}
	if raw[32]&flagUserPresent == 0 {
		return 0, ErrUserNotPresent
	}
	return binary.BigEndian.Uint32(raw[33:37]), nil
}

func parseAttestedCredentialData(raw []byte) ([]byte, []byte, error) {
	const (
		credentialIDOffset = authDataHeaderSize + aaguidSize
		coseKeyOffset      = credentialIDOffset + credentialIDLenSize
	)
	if len(raw) < coseKeyOffset {
		return nil, nil, fmt.Errorf("%w: authenticator data is %d bytes, too short for attested credential data", ErrMalformed, len(raw))
	}
	if raw[32]&flagAttested == 0 {
		return nil, nil, fmt.Errorf("%w: attested credential data flag not set", ErrMalformed)
	}
	idLen := int(binary.BigEndian.Uint16(raw[credentialIDOffset:coseKeyOffset]))
	if idLen == 0 || idLen > maxCredentialIDLen {
		return nil, nil, fmt.Errorf("%w: credential ID length %d not in [1, %d]", ErrMalformed, idLen, maxCredentialIDLen)
	}
	credentialEnd := coseKeyOffset + idLen
	if len(raw) <= credentialEnd {
		return nil, nil, fmt.Errorf("%w: credential ID or COSE key truncated", ErrMalformed)
	}
	return raw[coseKeyOffset:credentialEnd], raw[credentialEnd:], nil
}

func verifyAssertionSignature(publicKey crypto.PublicKey, authData, clientDataJSON, signature []byte) error {
	clientHash := sha256.Sum256(clientDataJSON)
	signed := make([]byte, 0, len(authData)+len(clientHash))
	signed = append(signed, authData...)
	signed = append(signed, clientHash[:]...)
	switch key := publicKey.(type) {
	case *ecdsa.PublicKey:
		if key == nil {
			return fmt.Errorf("%w: nil ECDSA public key", ErrMalformed)
		}
		if key.Curve != elliptic.P256() {
			return fmt.Errorf("%w: ECDSA curve is not P-256", ErrUnsupportedAlgorithm)
		}
		digest := sha256.Sum256(signed)
		if !ecdsa.VerifyASN1(key, digest[:], signature) {
			return ErrSignature
		}
	case ed25519.PublicKey:
		if len(key) != ed25519.PublicKeySize {
			return fmt.Errorf("%w: Ed25519 public key is %d bytes, want %d", ErrMalformed, len(key), ed25519.PublicKeySize)
		}
		if !ed25519.Verify(key, signed, signature) {
			return ErrSignature
		}
	default:
		return fmt.Errorf("%w: public key type %T", ErrUnsupportedAlgorithm, publicKey)
	}
	return nil
}

func checkSignCount(stored, got uint32) error {
	if (stored != 0 || got != 0) && got <= stored {
		return fmt.Errorf("%w: stored %d, got %d", ErrSignCount, stored, got)
	}
	return nil
}
