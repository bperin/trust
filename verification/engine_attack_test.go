package verification

import (
	"context"
	"crypto"
	"crypto/elliptic"
	"encoding/asn1"
	"encoding/base64"
	"errors"
	"math/big"
	"testing"
	"time"

	"github.com/bperin/trust/authority"
	"github.com/bperin/trust/crypto/ed25519"
	"github.com/bperin/trust/crypto/secp256k1"
	"github.com/bperin/trust/identity/did"
	"github.com/bperin/trust/signature"
)

// attackEngineAlgorithms lists every registered signature algorithm.
var attackEngineAlgorithms = []signature.Algorithm{
	signature.AlgorithmEdDSA,
	signature.AlgorithmES256K,
	signature.AlgorithmES256,
	signature.AlgorithmES384,
	signature.AlgorithmPS256,
	signature.AlgorithmPS384,
	signature.AlgorithmPS512,
	signature.AlgorithmRS256,
	signature.AlgorithmRS384,
	signature.AlgorithmRS512,
	signature.AlgorithmMLDSA44,
	signature.AlgorithmMLDSA65,
	signature.AlgorithmMLDSA87,
}

// attackEnginePublicKeys returns one public key for every registered algorithm.
func attackEnginePublicKeys(t *testing.T) map[signature.Algorithm]crypto.PublicKey {
	t.Helper()
	out := make(map[signature.Algorithm]crypto.PublicKey, len(attackEngineAlgorithms))
	for _, alg := range attackEngineAlgorithms {
		_, pub := newKeyPair(t, alg)
		out[alg] = pub
	}
	return out
}

// attackCurveOrder returns the group order and coordinate width for an ECDSA alg.
func attackCurveOrder(t *testing.T, alg signature.Algorithm) (*big.Int, int) {
	t.Helper()
	switch alg {
	case signature.AlgorithmES256:
		return elliptic.P256().Params().N, 32
	case signature.AlgorithmES384:
		return elliptic.P384().Params().N, 48
	case signature.AlgorithmES256K:
		n, _ := new(big.Int).SetString("fffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141", 16)
		return n, 32
	default:
		t.Fatalf("no curve order for %s", alg.JOSE())
		return nil, 0
	}
}

// attackHighSDER rewrites a fixture signature (DER, or r||s for ES256K) to high-s.
func attackHighSDER(t *testing.T, alg signature.Algorithm, sig []byte) []byte {
	t.Helper()
	n, size := attackCurveOrder(t, alg)
	half := new(big.Int).Rsh(n, 1)
	if alg == signature.AlgorithmES256K {
		if len(sig) != 2*size {
			t.Fatalf("ES256K signature length = %d, want %d", len(sig), 2*size)
		}
		out := append([]byte(nil), sig...)
		s := new(big.Int).SetBytes(out[size:])
		if s.Cmp(half) <= 0 {
			s = new(big.Int).Sub(n, s)
		}
		s.FillBytes(out[size:])
		return out
	}
	var parsed struct{ R, S *big.Int }
	if _, err := asn1.Unmarshal(sig, &parsed); err != nil {
		t.Fatalf("unmarshal DER signature for %s: got %v, want nil", alg.JOSE(), err)
	}
	if parsed.S.Cmp(half) <= 0 {
		parsed.S = new(big.Int).Sub(n, parsed.S)
	}
	out, err := asn1.Marshal(parsed)
	if err != nil {
		t.Fatalf("marshal high-s DER signature for %s: got %v, want nil", alg.JOSE(), err)
	}
	return out
}

// attackFlipLastByte returns a copy of b with its last byte flipped.
func attackFlipLastByte(b []byte) []byte {
	out := append([]byte(nil), b...)
	if len(out) > 0 {
		out[len(out)-1] ^= 0x01
	}
	return out
}

// attackSetHopStatus rewrites a chain hop's status and repairs proofs and refs from that hop down.
func attackSetHopStatus(t *testing.T, f *fixture, hop int, status authority.Status) {
	t.Helper()
	ctx := context.Background()
	f.chain[hop].Authority.Status = status
	signers := []struct {
		priv  crypto.PrivateKey
		keyID string
	}{
		{priv: f.midPriv, keyID: "mid-key"},
		{priv: f.rootPriv, keyID: "root-key"},
		{priv: f.rootPriv, keyID: "root-key"},
	}
	for i := hop; i >= 0; i-- {
		if i < hop {
			if err := setParentFromHash(f.chain[i].Authority, f.chain[i+1].Authority); err != nil {
				t.Fatalf("relink hop %d: got %v, want nil", i, err)
			}
		}
		if err := authority.SignAuthority(ctx, f.chain[i].Authority, mustSigner(t, signers[i].priv), signers[i].keyID); err != nil {
			t.Fatalf("re-sign hop %d: got %v, want nil", i, err)
		}
	}
	leafHash, err := authority.CanonicalHash(f.chain[0].Authority)
	if err != nil {
		t.Fatalf("leaf canonical hash: got %v, want nil", err)
	}
	f.att.AuthorityRef = hashRefHex(leafHash)
	f.resignAttestation(t)
}

// attackSetAttestationStatus rewrites the attestation status and re-signs it.
func attackSetAttestationStatus(t *testing.T, f *fixture, status authority.Status) {
	t.Helper()
	f.att.Status = status
	f.resignAttestation(t)
}

// attackSetAttestationKeyVersion rewrites the attestation key version and re-signs it.
func attackSetAttestationKeyVersion(t *testing.T, f *fixture, version uint64) {
	t.Helper()
	f.att.SigningKeyVersion = version
	f.resignAttestation(t)
}

// attackAssertFailure asserts res contains a failure for check wrapping wantErr at hop.
func attackAssertFailure(t *testing.T, res *Result, check CheckID, wantErr error, hop int) {
	t.Helper()
	if res == nil {
		t.Fatalf("Verify returned nil result, want a failure at %s", check)
	}
	if res.Valid {
		t.Errorf("Valid = true, want false (failure at %s)", check)
	}
	fail := failureFor(res, check)
	if fail == nil {
		t.Fatalf("failure for %s missing; failures = %v", check, res.Failures)
	}
	if !errors.Is(fail.Err, wantErr) {
		t.Errorf("failure %s error = %v, want errors.Is(_, %v)", check, fail.Err, wantErr)
	}
	if fail.Hop != hop {
		t.Errorf("failure %s hop = %d, want %d", check, fail.Hop, hop)
	}
}

// attackAssertValid asserts res is valid and carries no failures.
func attackAssertValid(t *testing.T, res *Result, err error) {
	t.Helper()
	if err != nil {
		t.Fatalf("Verify: got error %v, want nil", err)
	}
	if res == nil {
		t.Fatalf("Verify: got nil result, want valid result")
	}
	if !res.Valid || len(res.Failures) != 0 {
		t.Errorf("Valid = %v with failures %v, want valid with no failures", res.Valid, res.Failures)
	}
}

// TestAttackEngineSigningKeyAlgorithmConfusion verifies every cross-algorithm signing key framing is rejected.
func TestAttackEngineSigningKeyAlgorithmConfusion(t *testing.T) {
	t.Parallel()
	pubs := attackEnginePublicKeys(t)
	for _, signerAlg := range attackEngineAlgorithms {
		signerAlg := signerAlg
		f := buildFixtureAlg(t, signerAlg)
		for _, verifierAlg := range attackEngineAlgorithms {
			if verifierAlg == signerAlg {
				continue
			}
			verifierAlg := verifierAlg
			t.Run(signerAlg.JOSE()+"_attestation_with_"+verifierAlg.JOSE()+"_signing_key", func(t *testing.T) {
				in := f.inputs()
				in.SigningKey = pubs[verifierAlg]
				res, err := NewEngine().Verify(in)
				if err != nil {
					t.Fatalf("Verify: got error %v, want nil", err)
				}
				attackAssertFailure(t, res, CheckSignature, ErrSignatureKeyMismatch, -1)
			})
		}
	}

	// Authority proofs cross-checked with a key of another algorithm.
	edFixture := buildFixture(t)
	for _, verifierAlg := range attackEngineAlgorithms {
		if verifierAlg == signature.AlgorithmEdDSA {
			continue
		}
		verifierAlg := verifierAlg
		for _, hop := range []int{0, 1, 2} {
			hop := hop
			t.Run("authority_proof_hop_"+string(rune('0'+hop))+"_with_"+verifierAlg.JOSE()+"_key", func(t *testing.T) {
				in := edFixture.inputs()
				in.Chain = append([]AuthorityHop(nil), edFixture.chain...)
				in.Chain[hop] = AuthorityHop{Authority: edFixture.chain[hop].Authority, PublicKey: pubs[verifierAlg]}
				res, err := NewEngine().Verify(in)
				if err != nil {
					t.Fatalf("Verify: got error %v, want nil", err)
				}
				attackAssertFailure(t, res, CheckAuthorityProof, ErrAuthorityInvalid, hop)
			})
		}
	}
}

// TestAttackEngineKeySubstitution verifies swapped signing keys, tampered proofs, and mutated authority content are rejected.
func TestAttackEngineKeySubstitution(t *testing.T) {
	t.Parallel()
	_, otherEdPub := newKeyPair(t, signature.AlgorithmEdDSA)

	tests := []struct {
		name      string
		setup     func(t *testing.T, f *fixture) Inputs
		wantCheck CheckID
		wantErr   error
		wantHop   int
	}{
		{
			name: "same algorithm substituted signing key",
			setup: func(t *testing.T, f *fixture) Inputs {
				in := f.inputs()
				in.SigningKey = otherEdPub
				return in
			},
			wantCheck: CheckSignature,
			wantErr:   ErrSignatureMismatch,
			wantHop:   -1,
		},
		{
			name: "empty attestation signature",
			setup: func(t *testing.T, f *fixture) Inputs {
				f.att.Signature = nil
				return f.inputs()
			},
			wantCheck: CheckSignature,
			wantErr:   ErrSignatureMismatch,
			wantHop:   -1,
		},
		{
			name: "flipped attestation signature byte",
			setup: func(t *testing.T, f *fixture) Inputs {
				f.att.Signature = attackFlipLastByte(f.att.Signature)
				return f.inputs()
			},
			wantCheck: CheckSignature,
			wantErr:   ErrSignatureMismatch,
			wantHop:   -1,
		},
		{
			name: "attestation signature transplanted from another issuance",
			setup: func(t *testing.T, f *fixture) Inputs {
				other := buildFixture(t)
				f.att.Signature = append([]byte(nil), other.att.Signature...)
				return f.inputs()
			},
			wantCheck: CheckSignature,
			wantErr:   ErrSignatureMismatch,
			wantHop:   -1,
		},
		{
			name: "leaf proof signature transplanted from mid hop",
			setup: func(t *testing.T, f *fixture) Inputs {
				cloned := *f.chain[0].Authority
				cloned.Proof.Signature = append([]byte(nil), f.chain[1].Authority.Proof.Signature...)
				in := f.inputs()
				in.Chain = append([]AuthorityHop(nil), f.chain...)
				in.Chain[0].Authority = &cloned
				return in
			},
			wantCheck: CheckAuthorityProof,
			wantErr:   ErrAuthorityInvalid,
			wantHop:   0,
		},
		{
			name: "mid authority subject rewritten after signing",
			setup: func(t *testing.T, f *fixture) Inputs {
				cloned := *f.chain[1].Authority
				cloned.Subject = "did:trust:mallory"
				in := f.inputs()
				in.Chain = append([]AuthorityHop(nil), f.chain...)
				in.Chain[1].Authority = &cloned
				return in
			},
			wantCheck: CheckAuthorityProof,
			wantErr:   ErrAuthorityInvalid,
			wantHop:   1,
		},
		{
			name: "leaf hop public key swapped to another same-alg key",
			setup: func(t *testing.T, f *fixture) Inputs {
				in := f.inputs()
				in.Chain = append([]AuthorityHop(nil), f.chain...)
				in.Chain[0] = AuthorityHop{Authority: f.chain[0].Authority, PublicKey: otherEdPub}
				return in
			},
			wantCheck: CheckAuthorityProof,
			wantErr:   ErrAuthorityInvalid,
			wantHop:   0,
		},
		{
			name: "root hop public key swapped to another same-alg key",
			setup: func(t *testing.T, f *fixture) Inputs {
				in := f.inputs()
				in.Chain = append([]AuthorityHop(nil), f.chain...)
				in.Chain[2] = AuthorityHop{Authority: f.chain[2].Authority, PublicKey: otherEdPub}
				return in
			},
			wantCheck: CheckAuthorityProof,
			wantErr:   ErrAuthorityInvalid,
			wantHop:   2,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			f := buildFixture(t)
			in := tt.setup(t, f)
			res, err := NewEngine().Verify(in)
			if err != nil {
				t.Fatalf("Verify: got error %v, want nil", err)
			}
			attackAssertFailure(t, res, tt.wantCheck, tt.wantErr, tt.wantHop)
		})
	}
}

// TestAttackEngineDIDResolutionSpoof verifies resolver documents whose keys do not match the supplied keys are rejected.
func TestAttackEngineDIDResolutionSpoof(t *testing.T) {
	t.Parallel()
	_, otherEdPub := newKeyPair(t, signature.AlgorithmEdDSA)
	_, secpPub := newKeyPair(t, signature.AlgorithmES256K)
	secpRaw := secpPub.(*secp256k1.PublicKey).BytesUncompressed()

	tests := []struct {
		name      string
		mutate    func(t *testing.T, f *fixture)
		wantCheck CheckID
		wantErr   error
		wantHop   int
	}{
		{
			name: "leaf doc binds keyID to a different same-alg key",
			mutate: func(t *testing.T, f *fixture) {
				f.resolver.docs[testLeafDID] = &did.Document{
					ID:                 testLeafDID,
					VerificationMethod: []did.Method{methodFor(t, testLeafDID, "att-key", otherEdPub)},
				}
			},
			wantCheck: CheckKeyBinding,
			wantErr:   ErrKeyBinding,
			wantHop:   -1,
		},
		{
			name: "leaf doc binds keyID to a different-alg key",
			mutate: func(t *testing.T, f *fixture) {
				f.resolver.docs[testLeafDID] = &did.Document{
					ID:                 testLeafDID,
					VerificationMethod: []did.Method{methodFor(t, testLeafDID, "att-key", secpPub)},
				}
			},
			wantCheck: CheckKeyBinding,
			wantErr:   ErrKeyBinding,
			wantHop:   -1,
		},
		{
			name: "leaf doc key differs from SigningKey in one byte",
			mutate: func(t *testing.T, f *fixture) {
				f.resolver.docs[testLeafDID] = &did.Document{
					ID:                 testLeafDID,
					VerificationMethod: []did.Method{methodFor(t, testLeafDID, "att-key", attackFlipEdKey(t, f.attPub))},
				}
			},
			wantCheck: CheckKeyBinding,
			wantErr:   ErrKeyBinding,
			wantHop:   -1,
		},
		{
			name: "leaf doc lacks the referenced keyID",
			mutate: func(t *testing.T, f *fixture) {
				f.resolver.docs[testLeafDID] = &did.Document{
					ID:                 testLeafDID,
					VerificationMethod: []did.Method{methodFor(t, testLeafDID, "other-key", f.attPub)},
				}
			},
			wantCheck: CheckKeyBinding,
			wantErr:   ErrKeyBinding,
			wantHop:   -1,
		},
		{
			name: "leaf DID fails to resolve",
			mutate: func(t *testing.T, f *fixture) {
				delete(f.resolver.docs, testLeafDID)
			},
			wantCheck: CheckKeyBinding,
			wantErr:   ErrKeyBinding,
			wantHop:   -1,
		},
		{
			name: "leaf suite type contradicts secp256k1 key material",
			mutate: func(t *testing.T, f *fixture) {
				f.resolver.docs[testLeafDID] = &did.Document{
					ID: testLeafDID,
					VerificationMethod: []did.Method{{
						ID:                 testLeafDID + "#att-key",
						Type:               "Ed25519VerificationKey2020",
						PublicKeyMultibase: multibaseU(secpRaw),
					}},
				}
			},
			wantCheck: CheckKeyBinding,
			wantErr:   ErrKeyBinding,
			wantHop:   -1,
		},
		{
			name: "mid doc binds mid-key to a different key",
			mutate: func(t *testing.T, f *fixture) {
				f.resolver.docs[testMidDID] = &did.Document{
					ID:                 testMidDID,
					VerificationMethod: []did.Method{methodFor(t, testMidDID, "mid-key", otherEdPub)},
				}
			},
			wantCheck: CheckChainLink,
			wantErr:   ErrKeyBinding,
			wantHop:   0,
		},
		{
			name: "mid doc lacks the referenced keyID",
			mutate: func(t *testing.T, f *fixture) {
				f.resolver.docs[testMidDID] = &did.Document{
					ID:                 testMidDID,
					VerificationMethod: []did.Method{methodFor(t, testMidDID, "other-key", f.midPub)},
				}
			},
			wantCheck: CheckChainLink,
			wantErr:   ErrKeyBinding,
			wantHop:   0,
		},
		{
			name: "root doc binds root-key to a different key",
			mutate: func(t *testing.T, f *fixture) {
				f.resolver.docs[testRootDID] = &did.Document{
					ID:                 testRootDID,
					VerificationMethod: []did.Method{methodFor(t, testRootDID, "root-key", otherEdPub)},
				}
			},
			wantCheck: CheckChainLink,
			wantErr:   ErrKeyBinding,
			wantHop:   1,
		},
		{
			name: "root doc lacks the referenced keyID",
			mutate: func(t *testing.T, f *fixture) {
				f.resolver.docs[testRootDID] = &did.Document{
					ID:                 testRootDID,
					VerificationMethod: []did.Method{methodFor(t, testRootDID, "other-key", f.rootPub)},
				}
			},
			wantCheck: CheckChainLink,
			wantErr:   ErrKeyBinding,
			wantHop:   1,
		},
	}
	for _, tt := range tests {
		tt := tt
		t.Run(tt.name, func(t *testing.T) {
			f := buildFixture(t)
			tt.mutate(t, f)
			res, err := NewEngine().Verify(f.inputs())
			if err != nil {
				t.Fatalf("Verify: got error %v, want nil", err)
			}
			attackAssertFailure(t, res, tt.wantCheck, tt.wantErr, tt.wantHop)
		})
	}
}

// attackFlipEdKey returns an Ed25519 public key differing from pub in one byte.
func attackFlipEdKey(t *testing.T, pub crypto.PublicKey) crypto.PublicKey {
	t.Helper()
	key, ok := pub.(*ed25519.PublicKey)
	if !ok {
		t.Fatalf("key type = %T, want *ed25519.PublicKey", pub)
	}
	raw := key.Bytes()
	raw[len(raw)-1] ^= 0x01
	out, err := ed25519.NewPublicKey(raw[:])
	if err != nil {
		t.Fatalf("ed25519.NewPublicKey(flipped): got %v, want nil", err)
	}
	return out
}

// TestAttackEngineRevocationResurrection verifies revoked, superseded, expired, and unknown hop states cannot verify.
func TestAttackEngineRevocationResurrection(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name      string
		hop       int
		status    authority.Status
		mutateAtt bool
		wantValid bool
		wantCheck CheckID
		wantErr   error
		wantHop   int
	}{
		{name: "control active mid hop", hop: 1, status: authority.StatusActive, wantValid: true},
		{name: "revoked mid hop", hop: 1, status: authority.StatusRevoked, wantCheck: CheckRevocation, wantErr: ErrRevoked, wantHop: 1},
		{name: "superseded mid hop", hop: 1, status: authority.StatusSuperseded, wantCheck: CheckRevocation, wantErr: ErrSuperseded, wantHop: 1},
		{name: "revoked root hop", hop: 2, status: authority.StatusRevoked, wantCheck: CheckRevocation, wantErr: ErrRevoked, wantHop: 2},
		{name: "superseded root hop", hop: 2, status: authority.StatusSuperseded, wantCheck: CheckRevocation, wantErr: ErrSuperseded, wantHop: 2},
		{name: "expired-status root hop", hop: 2, status: authority.StatusExpired, wantCheck: CheckRevocation, wantErr: ErrExpired, wantHop: 2},
		{name: "revoked leaf hop", hop: 0, status: authority.StatusRevoked, wantCheck: CheckRevocation, wantErr: ErrRevoked, wantHop: 0},
		{name: "superseded leaf hop", hop: 0, status: authority.StatusSuperseded, wantCheck: CheckRevocation, wantErr: ErrSuperseded, wantHop: 0},
		{name: "unknown hop status", hop: 1, status: authority.Status(99), wantCheck: CheckRevocation, wantErr: ErrAuthorityInvalid, wantHop: 1},
		{name: "revoked attestation", mutateAtt: true, status: authority.StatusRevoked, wantCheck: CheckAuthorization, wantErr: ErrAuthorityInvalid, wantHop: -1},
		{name: "superseded attestation", mutateAtt: true, status: authority.StatusSuperseded, wantCheck: CheckAuthorization, wantErr: ErrAuthorityInvalid, wantHop: -1},
	}
	for _, tt := range tests {
		tt := tt
		t.Run(tt.name, func(t *testing.T) {
			f := buildFixture(t)
			if tt.mutateAtt {
				attackSetAttestationStatus(t, f, tt.status)
			} else if tt.hop >= 0 {
				attackSetHopStatus(t, f, tt.hop, tt.status)
			}
			res, err := NewEngine().Verify(f.inputs())
			if tt.wantValid {
				attackAssertValid(t, res, err)
				return
			}
			if err != nil {
				t.Fatalf("Verify: got error %v, want nil", err)
			}
			attackAssertFailure(t, res, tt.wantCheck, tt.wantErr, tt.wantHop)
		})
	}
}

// TestAttackEngineKeyVersionResurrection verifies superseded and revoked signing-key versions are rejected.
func TestAttackEngineKeyVersionResurrection(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name       string
		setVersion *int
		history    func(now time.Time) []KeyVersion
		wantValid  bool
		wantErr    error
	}{
		{
			name: "control current version 1 bound",
			history: func(now time.Time) []KeyVersion {
				return []KeyVersion{{Version: 1, BoundAt: now.Add(-50 * time.Minute)}}
			},
			wantValid: true,
		},
		{
			name: "version 1 superseded by version 2",
			history: func(now time.Time) []KeyVersion {
				return []KeyVersion{
					{Version: 1, BoundAt: now.Add(-50 * time.Minute)},
					{Version: 2, BoundAt: now.Add(-10 * time.Minute)},
				}
			},
			wantErr: ErrKeyVersionSuperseded,
		},
		{
			name: "version 1 superseded by version 2 and revoked",
			history: func(now time.Time) []KeyVersion {
				return []KeyVersion{
					{Version: 1, BoundAt: now.Add(-50 * time.Minute), RevokedAt: now.Add(-10 * time.Minute)},
					{Version: 2, BoundAt: now.Add(-10 * time.Minute)},
				}
			},
			wantErr: ErrKeyVersionSuperseded,
		},
		{
			name: "version 1 revoked at evaluation instant",
			history: func(now time.Time) []KeyVersion {
				return []KeyVersion{{Version: 1, BoundAt: now.Add(-50 * time.Minute), RevokedAt: now}}
			},
			wantErr: ErrRevoked,
		},
		{
			name: "version 1 revoked earlier",
			history: func(now time.Time) []KeyVersion {
				return []KeyVersion{{Version: 1, BoundAt: now.Add(-50 * time.Minute), RevokedAt: now.Add(-10 * time.Minute)}}
			},
			wantErr: ErrRevoked,
		},
		{
			name: "version 1 revocation in the future",
			history: func(now time.Time) []KeyVersion {
				return []KeyVersion{{Version: 1, BoundAt: now.Add(-50 * time.Minute), RevokedAt: now.Add(10 * time.Minute)}}
			},
			wantValid: true,
		},
		{
			name:       "attestation version 0 superseded by bound version 1",
			setVersion: attackVersionPtr(0),
			history: func(now time.Time) []KeyVersion {
				return []KeyVersion{{Version: 1, BoundAt: now.Add(-50 * time.Minute)}}
			},
			wantErr: ErrKeyVersionSuperseded,
		},
		{
			name:       "attestation version 2 not yet bound against version 1",
			setVersion: attackVersionPtr(2),
			history: func(now time.Time) []KeyVersion {
				return []KeyVersion{{Version: 1, BoundAt: now.Add(-50 * time.Minute)}}
			},
			wantErr: ErrKeyBinding,
		},
		{
			name: "version 1 bound only in the future",
			history: func(now time.Time) []KeyVersion {
				return []KeyVersion{{Version: 1, BoundAt: now.Add(10 * time.Minute)}}
			},
			wantErr: ErrKeyBinding,
		},
		{
			name:       "attestation reissued under newly bound version 2",
			setVersion: attackVersionPtr(2),
			history: func(now time.Time) []KeyVersion {
				return []KeyVersion{
					{Version: 1, BoundAt: now.Add(-50 * time.Minute)},
					{Version: 2, BoundAt: now.Add(-10 * time.Minute)},
				}
			},
			wantValid: true,
		},
	}
	for _, tt := range tests {
		tt := tt
		t.Run(tt.name, func(t *testing.T) {
			f := buildFixture(t)
			if tt.setVersion != nil {
				attackSetAttestationKeyVersion(t, f, uint64(*tt.setVersion))
			}
			in := f.inputs()
			in.KeyVersions = tt.history(f.now)
			res, err := NewEngine().Verify(in)
			if tt.wantValid {
				attackAssertValid(t, res, err)
				return
			}
			if err != nil {
				t.Fatalf("Verify: got error %v, want nil", err)
			}
			attackAssertFailure(t, res, CheckKeyBinding, tt.wantErr, -1)
		})
	}
}

// TestAttackEngineReplay replays a spent nonce end-to-end through Engine.Verify.
func TestAttackEngineReplay(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name      string
		setup     func(t *testing.T, f *fixture) Inputs
		wantValid bool
	}{
		{
			name: "fresh nonce passes",
			setup: func(t *testing.T, f *fixture) Inputs {
				in := f.inputs()
				in.SpentChecker = &fakeSpentChecker{spent: map[string]bool{}}
				return in
			},
			wantValid: true,
		},
		{
			name: "spent nonce fails with ErrReplay",
			setup: func(t *testing.T, f *fixture) Inputs {
				in := f.inputs()
				in.SpentChecker = &fakeSpentChecker{spent: map[string]bool{string(f.att.Nonce): true}}
				return in
			},
		},
		{
			name: "empty nonce with checker fails with ErrReplay",
			setup: func(t *testing.T, f *fixture) Inputs {
				f.att.Nonce = nil
				f.resignAttestation(t)
				in := f.inputs()
				in.SpentChecker = &fakeSpentChecker{spent: map[string]bool{}}
				return in
			},
		},
		{
			name: "checker error fails closed with ErrReplay",
			setup: func(t *testing.T, f *fixture) Inputs {
				in := f.inputs()
				in.SpentChecker = &fakeSpentChecker{err: errors.New("nonce store unavailable")}
				return in
			},
		},
		{
			name: "nil checker skips single-use",
			setup: func(t *testing.T, f *fixture) Inputs {
				return f.inputs()
			},
			wantValid: true,
		},
	}
	for _, tt := range tests {
		tt := tt
		t.Run(tt.name, func(t *testing.T) {
			f := buildFixture(t)
			in := tt.setup(t, f)
			res, err := NewEngine().Verify(in)
			if tt.wantValid {
				attackAssertValid(t, res, err)
				return
			}
			if err != nil {
				t.Fatalf("Verify: got error %v, want nil", err)
			}
			attackAssertFailure(t, res, CheckSingleUse, ErrReplay, -1)
		})
	}

	t.Run("reuse of the same nonce across two Verify calls", func(t *testing.T) {
		f := buildFixture(t)
		checker := &fakeSpentChecker{spent: map[string]bool{}}
		in := f.inputs()
		in.SpentChecker = checker
		first, err := NewEngine().Verify(in)
		attackAssertValid(t, first, err)
		checker.spent[string(f.att.Nonce)] = true
		second, err := NewEngine().Verify(in)
		if err != nil {
			t.Fatalf("second Verify: got error %v, want nil", err)
		}
		attackAssertFailure(t, second, CheckSingleUse, ErrReplay, -1)
	})
}

// TestAttackEngineRequiredInputs verifies nil and omitted required inputs are programmer errors, not Valid.
func TestAttackEngineRequiredInputs(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name    string
		setup   func(t *testing.T, f *fixture) Inputs
		wantErr error
	}{
		{
			name: "nil attestation",
			setup: func(t *testing.T, f *fixture) Inputs {
				in := f.inputs()
				in.Attestation = nil
				return in
			},
			wantErr: ErrNilAttestation,
		},
		{
			name: "nil signing key",
			setup: func(t *testing.T, f *fixture) Inputs {
				in := f.inputs()
				in.SigningKey = nil
				return in
			},
			wantErr: ErrNilSigningKey,
		},
		{
			name: "nil chain",
			setup: func(t *testing.T, f *fixture) Inputs {
				in := f.inputs()
				in.Chain = nil
				return in
			},
			wantErr: ErrEmptyChain,
		},
		{
			name: "empty chain",
			setup: func(t *testing.T, f *fixture) Inputs {
				in := f.inputs()
				in.Chain = []AuthorityHop{}
				return in
			},
			wantErr: ErrEmptyChain,
		},
		{
			name: "nil hop authority",
			setup: func(t *testing.T, f *fixture) Inputs {
				in := f.inputs()
				in.Chain = []AuthorityHop{{Authority: nil, PublicKey: f.midPub}}
				return in
			},
			wantErr: authority.ErrNilAuthority,
		},
	}
	for _, tt := range tests {
		tt := tt
		t.Run(tt.name, func(t *testing.T) {
			f := buildFixture(t)
			in := tt.setup(t, f)
			res, err := NewEngine().Verify(in)
			if err == nil {
				t.Fatalf("Verify(%s): got nil error and result %+v, want programmer error", tt.name, res)
			}
			if !errors.Is(err, tt.wantErr) {
				t.Errorf("Verify(%s): got error %v, want errors.Is(_, %v)", tt.name, err, tt.wantErr)
			}
			if res != nil {
				t.Errorf("Verify(%s): got result %+v, want nil", tt.name, res)
			}
		})
	}
}

// TestAttackEngineHighSMalleability verifies high-s ECDSA attestation and authority signatures are rejected.
func TestAttackEngineHighSMalleability(t *testing.T) {
	t.Parallel()
	algs := []signature.Algorithm{signature.AlgorithmES256, signature.AlgorithmES384, signature.AlgorithmES256K}
	for _, alg := range algs {
		alg := alg
		t.Run(alg.JOSE()+"_attestation_signature", func(t *testing.T) {
			for _, variant := range []struct {
				name   string
				mutate func(t *testing.T, sig []byte) []byte
			}{
				{name: "high_s", mutate: func(t *testing.T, sig []byte) []byte { return attackHighSDER(t, alg, sig) }},
				{name: "flipped", mutate: func(t *testing.T, sig []byte) []byte { return attackFlipLastByte(sig) }},
			} {
				variant := variant
				t.Run(variant.name, func(t *testing.T) {
					f := buildFixtureAlg(t, alg)
					f.att.Signature = variant.mutate(t, f.att.Signature)
					res, err := NewEngine().Verify(f.inputs())
					if err != nil {
						t.Fatalf("Verify: got error %v, want nil", err)
					}
					attackAssertFailure(t, res, CheckSignature, ErrSignatureMismatch, -1)
				})
			}
		})
		t.Run(alg.JOSE()+"_authority_proof_signature", func(t *testing.T) {
			for _, variant := range []struct {
				name   string
				mutate func(t *testing.T, sig []byte) []byte
			}{
				{name: "high_s", mutate: func(t *testing.T, sig []byte) []byte { return attackHighSDER(t, alg, sig) }},
				{name: "flipped", mutate: func(t *testing.T, sig []byte) []byte { return attackFlipLastByte(sig) }},
			} {
				variant := variant
				t.Run(variant.name, func(t *testing.T) {
					f := buildFixtureAlg(t, alg)
					f.chain[0].Authority.Proof.Signature = variant.mutate(t, f.chain[0].Authority.Proof.Signature)
					res, err := NewEngine().Verify(f.inputs())
					if err != nil {
						t.Fatalf("Verify: got error %v, want nil", err)
					}
					attackAssertFailure(t, res, CheckAuthorityProof, ErrAuthorityInvalid, 0)
				})
			}
		})
	}
}

// TestAttackEngineDIDDocumentJWKPanic verifies an off-curve secp256k1 JWK in a DID document is rejected without panicking.
func TestAttackEngineDIDDocumentJWKPanic(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name      string
		doc       string
		keyID     string
		key       func(f *fixture) crypto.PublicKey
		wantCheck CheckID
		wantHop   int
	}{
		{name: "leaf attestation key", doc: testLeafDID, keyID: "att-key", key: func(f *fixture) crypto.PublicKey { return f.attPub }, wantCheck: CheckKeyBinding, wantHop: -1},
		{name: "mid delegation key", doc: testMidDID, keyID: "mid-key", key: func(f *fixture) crypto.PublicKey { return f.midPub }, wantCheck: CheckChainLink, wantHop: 0},
		{name: "root authority key", doc: testRootDID, keyID: "root-key", key: func(f *fixture) crypto.PublicKey { return f.rootPub }, wantCheck: CheckChainLink, wantHop: 1},
	}
	for _, tt := range tests {
		tt := tt
		t.Run(tt.name, func(t *testing.T) {
			f := buildFixtureAlg(t, signature.AlgorithmES256)
			jwkMap := map[string]any{
				"kty": "EC",
				"crv": "secp256k1",
				"alg": "ES256K",
				"x":   attackP256Coord(t, tt.key(f), true),
				"y":   attackP256Coord(t, tt.key(f), false),
			}
			f.resolver.docs[tt.doc] = &did.Document{
				ID: tt.doc,
				VerificationMethod: []did.Method{{
					ID:           tt.doc + "#" + tt.keyID,
					Type:         "JsonWebKey2020",
					PublicKeyJWK: jwkMap,
				}},
			}
			var (
				res      *Result
				err      error
				panicked bool
			)
			func() {
				defer func() {
					if r := recover(); r != nil {
						panicked = true
						t.Errorf("Engine.Verify(%s) panicked: %v, want a rejection failure", tt.name, r)
					}
				}()
				res, err = NewEngine().Verify(f.inputs())
			}()
			if panicked {
				return
			}
			if err != nil {
				t.Fatalf("Verify: got error %v, want nil with failure", err)
			}
			attackAssertFailure(t, res, tt.wantCheck, ErrKeyBinding, tt.wantHop)
		})
	}
}

// attackP256Coord encodes the x or y coordinate of a P-256 public key as base64url.
func attackP256Coord(t *testing.T, pub crypto.PublicKey, xCoord bool) string {
	t.Helper()
	key, ok := pub.(interface {
		X() *big.Int
		Y() *big.Int
	})
	if !ok {
		t.Fatalf("key type = %T, want a P-256 public key", pub)
	}
	v := key.Y()
	if xCoord {
		v = key.X()
	}
	out := make([]byte, 32)
	v.FillBytes(out)
	return base64.RawURLEncoding.EncodeToString(out)
}

// attackVersionPtr returns a pointer to v for table cases that rewrite a version.
func attackVersionPtr(v int) *int { return &v }
