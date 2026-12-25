package webauthn

import (
	"bytes"
	"testing"
)

func TestNewChallenge(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name string
		run  func(t *testing.T)
	}{
		{
			name: "returns 32 bytes",
			run: func(t *testing.T) {
				challenge, err := NewChallenge()
				if err != nil {
					t.Fatalf("NewChallenge() error = %v, want nil", err)
				}
				if len(challenge) != challengeSize {
					t.Fatalf("len(NewChallenge()) = %d, want %d", len(challenge), challengeSize)
				}
			},
		},
		{
			name: "returns distinct values",
			run: func(t *testing.T) {
				first, err := NewChallenge()
				if err != nil {
					t.Fatalf("NewChallenge() error = %v, want nil", err)
				}
				second, err := NewChallenge()
				if err != nil {
					t.Fatalf("NewChallenge() error = %v, want nil", err)
				}
				if bytes.Equal(first, second) {
					t.Fatalf("NewChallenge() = %x twice, want distinct challenges", first)
				}
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			tc.run(t)
		})
	}
}
