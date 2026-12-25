package verification

import (
	"bytes"
	"errors"
	"testing"

	"github.com/bperin/trust/attestation"
)

// fakeSpentChecker is an in-memory SpentChecker recording each nonce it is asked about.
type fakeSpentChecker struct {
	spent map[string]bool
	err   error
	calls [][]byte
}

// IsSpent reports whether nonce is in spent, or returns the configured error.
func (c *fakeSpentChecker) IsSpent(nonce []byte) (bool, error) {
	c.calls = append(c.calls, append([]byte(nil), nonce...))
	if c.err != nil {
		return false, c.err
	}
	return c.spent[string(nonce)], nil
}

// TestCheckSingleUse covers fresh, replayed, skipped, empty-nonce, and store-error outcomes.
func TestCheckSingleUse(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name         string
		setup        func(t *testing.T, f *fixture) Inputs
		wantValid    bool
		wantStatus   CheckStatus
		wantFailures int
		wantErr      error
	}{
		{
			name: "fresh unique nonce passes",
			setup: func(t *testing.T, f *fixture) Inputs {
				in := f.inputs()
				in.SpentChecker = &fakeSpentChecker{spent: map[string]bool{}}
				return in
			},
			wantValid:    true,
			wantStatus:   CheckPassed,
			wantFailures: 0,
		},
		{
			name: "replayed nonce fails with ErrReplay",
			setup: func(t *testing.T, f *fixture) Inputs {
				in := f.inputs()
				in.SpentChecker = &fakeSpentChecker{spent: map[string]bool{string(f.att.Nonce): true}}
				return in
			},
			wantValid:    false,
			wantStatus:   CheckFailed,
			wantFailures: 1,
			wantErr:      ErrReplay,
		},
		{
			name: "nil SpentChecker skips",
			setup: func(t *testing.T, f *fixture) Inputs {
				return f.inputs()
			},
			wantValid:    true,
			wantStatus:   CheckSkipped,
			wantFailures: 0,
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
			wantValid:    false,
			wantStatus:   CheckFailed,
			wantFailures: 1,
			wantErr:      ErrReplay,
		},
		{
			name: "IsSpent error fails closed with ErrReplay",
			setup: func(t *testing.T, f *fixture) Inputs {
				in := f.inputs()
				in.SpentChecker = &fakeSpentChecker{err: errors.New("spent store unavailable")}
				return in
			},
			wantValid:    false,
			wantStatus:   CheckFailed,
			wantFailures: 1,
			wantErr:      ErrReplay,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			f := buildFixture(t)
			in := tt.setup(t, f)
			res, err := NewEngine().Verify(in)
			if err != nil {
				t.Fatalf("Verify: %v", err)
			}
			if got := res.Valid; got != tt.wantValid {
				t.Fatalf("Valid = %v, want %v (failures: %v)", got, tt.wantValid, res.Failures)
			}
			if got := len(res.Failures); got != tt.wantFailures {
				t.Fatalf("Failures = %d, want %d: %v", got, tt.wantFailures, res.Failures)
			}
			got, ok := resultFor(res, CheckSingleUse)
			if !ok {
				t.Fatalf("CheckSingleUse missing from Checks")
			}
			if got.Status != tt.wantStatus {
				t.Errorf("CheckSingleUse status = %v, want %v", got.Status, tt.wantStatus)
			}
			fail := failureFor(res, CheckSingleUse)
			if tt.wantErr == nil {
				if fail != nil {
					t.Errorf("unexpected CheckSingleUse failure: %v", fail.Err)
				}
				return
			}
			if fail == nil {
				t.Fatalf("CheckSingleUse failure missing, want %v", tt.wantErr)
			}
			if !errors.Is(fail.Err, tt.wantErr) {
				t.Errorf("failure.Err = %v, want wrapping %v", fail.Err, tt.wantErr)
			}
		})
	}
}

// TestCheckSingleUse_PresentsNonce asserts the checker receives the attestation nonce exactly once.
func TestCheckSingleUse_PresentsNonce(t *testing.T) {
	t.Parallel()

	f := buildFixture(t)
	checker := &fakeSpentChecker{spent: map[string]bool{}}
	in := f.inputs()
	in.SpentChecker = checker
	if _, err := NewEngine().Verify(in); err != nil {
		t.Fatalf("Verify: %v", err)
	}
	if got := len(checker.calls); got != 1 {
		t.Fatalf("IsSpent calls = %d, want 1", got)
	}
	if got := checker.calls[0]; !bytes.Equal(got, f.att.Nonce) {
		t.Errorf("IsSpent nonce = %x, want %x", got, f.att.Nonce)
	}
}

// TestTamperedNonceFailsSignatureCheck asserts swapping the nonce after signing is rejected by the pipeline.
func TestTamperedNonceFailsSignatureCheck(t *testing.T) {
	t.Parallel()

	f := buildFixture(t)
	if err := attestation.VerifySignature(f.att, f.attPub); err != nil {
		t.Fatalf("VerifySignature(fresh) = %v, want nil", err)
	}
	f.att.Nonce[0] ^= 0xFF
	if err := attestation.VerifySignature(f.att, f.attPub); !errors.Is(err, attestation.ErrTamperedAttestation) {
		t.Fatalf("VerifySignature(tampered nonce) = %v, want %v", err, attestation.ErrTamperedAttestation)
	}
	in := f.inputs()
	in.SpentChecker = &fakeSpentChecker{spent: map[string]bool{}}
	res, err := NewEngine().Verify(in)
	if err != nil {
		t.Fatalf("Verify: %v", err)
	}
	if res.Valid {
		t.Fatal("Valid = true, want false for a tampered nonce")
	}
	fail := failureFor(res, CheckSignature)
	if fail == nil {
		t.Fatalf("CheckSignature failure missing: %v", res.Failures)
	}
	if !errors.Is(fail.Err, ErrSignatureMismatch) {
		t.Errorf("signature failure = %v, want %v", fail.Err, ErrSignatureMismatch)
	}
}

// resultFor returns the CheckResult for id from res.
func resultFor(res *Result, id CheckID) (CheckResult, bool) {
	for _, cr := range res.Checks {
		if cr.ID == id {
			return cr, true
		}
	}
	return CheckResult{}, false
}

// failureFor returns the Failure for id from res.
func failureFor(res *Result, id CheckID) *Failure {
	for i := range res.Failures {
		if res.Failures[i].Check == id {
			return &res.Failures[i]
		}
	}
	return nil
}
