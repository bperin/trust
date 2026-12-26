package main

import (
	"bytes"
	"context"
	"strings"
	"testing"
)

func TestRunVersion(t *testing.T) {
	var stdout, stderr bytes.Buffer
	if code := run(context.Background(), []string{"version"}, &stdout, &stderr); code != 0 {
		t.Fatalf("version exit code = %d, want 0 (stderr: %s)", code, stderr.String())
	}
	if got := stdout.String(); !strings.HasPrefix(got, "trustauth ") {
		t.Errorf("version output = %q, want prefix %q", got, "trustauth ")
	}
	if stderr.Len() != 0 {
		t.Errorf("version stderr = %q, want empty", stderr.String())
	}
}

func TestRunUsageErrors(t *testing.T) {
	cases := []struct {
		name string
		args []string
	}{
		{"no command", nil},
		{"unknown command", []string{"explode"}},
		{"init requires dsn", []string{"init"}},
		{"init rejects unknown flag", []string{"init", "--bogus"}},
		{"init rejects positional args", []string{"init", "--dsn", "postgres://unused", "extra"}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var stdout, stderr bytes.Buffer
			if code := run(context.Background(), tc.args, &stdout, &stderr); code != 2 {
				t.Errorf("run(%v) exit code = %d, want 2", tc.args, code)
			}
			if stderr.Len() == 0 {
				t.Errorf("run(%v) wrote no error to stderr", tc.args)
			}
		})
	}
}

func TestRunInitRejectsUnparseableDSN(t *testing.T) {
	var stdout, stderr bytes.Buffer
	code := run(context.Background(), []string{"init", "--dsn", "not a dsn"}, &stdout, &stderr)
	if code != 1 {
		t.Fatalf("init exit code = %d, want 1", code)
	}
	if !strings.Contains(stderr.String(), "trustauth: init:") {
		t.Errorf("init stderr = %q, want a trustauth: init: error", stderr.String())
	}
}

func TestRunInitHelp(t *testing.T) {
	var stdout, stderr bytes.Buffer
	if code := run(context.Background(), []string{"init", "--help"}, &stdout, &stderr); code != 0 {
		t.Errorf("init --help exit code = %d, want 0", code)
	}
	if !strings.Contains(stderr.String(), "--dsn") {
		t.Errorf("init --help stderr = %q, want --dsn usage", stderr.String())
	}
}
