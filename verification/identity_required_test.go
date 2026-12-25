package verification

import (
	"errors"
	"testing"
	"time"
)

// TestVerifyRequireIdentity covers fail-closed identity enforcement and the unchanged default.
func TestVerifyRequireIdentity(t *testing.T) {
	t.Parallel()
	f := buildFixture(t)
	tests := []struct {
		name         string
		require      bool
		nilResolver  bool
		keyVersions  []KeyVersion
		wantValid    bool
		wantFailures map[CheckID]error
	}{
		{
			name:        "nil resolver with option fails",
			require:     true,
			nilResolver: true,
			wantValid:   false,
			wantFailures: map[CheckID]error{
				CheckIdentity:   ErrIdentityRequired,
				CheckKeyBinding: ErrIdentityRequired,
			},
		},
		{
			name:        "nil resolver with option fails despite valid history",
			require:     true,
			nilResolver: true,
			keyVersions: []KeyVersion{{Version: 1, BoundAt: f.now.Add(-time.Hour)}},
			wantValid:   false,
			wantFailures: map[CheckID]error{
				CheckIdentity:   ErrIdentityRequired,
				CheckKeyBinding: ErrIdentityRequired,
			},
		},
		{
			name:         "nil resolver without option passes",
			require:      false,
			nilResolver:  true,
			wantValid:    true,
			wantFailures: map[CheckID]error{},
		},
		{
			name:         "resolver and history with option passes",
			require:      true,
			nilResolver:  false,
			keyVersions:  []KeyVersion{{Version: 1, BoundAt: f.now.Add(-time.Hour)}},
			wantValid:    true,
			wantFailures: map[CheckID]error{},
		},
		{
			name:         "empty key versions with option fails key binding",
			require:      true,
			nilResolver:  false,
			wantValid:    false,
			wantFailures: map[CheckID]error{CheckKeyBinding: ErrIdentityRequired},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			in := f.inputs()
			if tt.nilResolver {
				in.IdentityResolver = nil
			}
			in.KeyVersions = tt.keyVersions
			var opts []Option
			if tt.require {
				opts = append(opts, WithRequireIdentity())
			}
			res, err := NewEngine(opts...).Verify(in)
			if err != nil {
				t.Fatalf("Verify: %v", err)
			}
			if got, want := res.Valid, tt.wantValid; got != want {
				t.Errorf("Valid = %v, want %v", got, want)
			}
			if got, want := res.Valid, len(res.Failures) == 0; got != want {
				t.Errorf("Valid = %v, want %v (len(Failures)=%d)", got, want, len(res.Failures))
			}
			gotFailures := make(map[CheckID]error, len(res.Failures))
			for _, failure := range res.Failures {
				gotFailures[failure.Check] = failure.Err
			}
			if got, want := len(gotFailures), len(tt.wantFailures); got != want {
				t.Errorf("failure checks = %v, want %v", gotFailures, tt.wantFailures)
			}
			for check, wantErr := range tt.wantFailures {
				gotErr, ok := gotFailures[check]
				if !ok {
					t.Errorf("failure for %s missing, want %v", check, wantErr)
					continue
				}
				if got, want := errors.Is(gotErr, wantErr), true; got != want {
					t.Errorf("errors.Is(%v, %v) = %v, want %v", gotErr, wantErr, got, want)
				}
			}
			for check, gotErr := range gotFailures {
				if _, ok := tt.wantFailures[check]; !ok {
					t.Errorf("unexpected failure for %s: %v", check, gotErr)
				}
			}
		})
	}
}
