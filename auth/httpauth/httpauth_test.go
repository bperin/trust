package httpauth

import (
	"context"
	"encoding/base64"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

type testActor struct {
	ID   string
	Role string
}

func TestExtractBearer(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name    string
		headers []string
		want    string
		wantErr error
	}{
		{name: "missing header", headers: nil, wantErr: ErrMissingBearer},
		{name: "empty header", headers: []string{""}, wantErr: ErrInvalidBearer},
		{name: "basic scheme", headers: []string{"Basic abc"}, wantErr: ErrInvalidBearer},
		{name: "bearer no token", headers: []string{"Bearer   "}, wantErr: ErrInvalidBearer},
		{name: "multiple headers", headers: []string{"Bearer a", "Bearer b"}, wantErr: ErrInvalidBearer},
		{name: "extra whitespace in token", headers: []string{"Bearer a b"}, wantErr: ErrInvalidBearer},
		{name: "valid bearer", headers: []string{"Bearer tok_123"}, want: "tok_123"},
		{name: "lowercase bearer", headers: []string{"bearer tok_abc"}, want: "tok_abc"},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			req := httptest.NewRequest(http.MethodGet, "/api/series", nil)
			for _, h := range tc.headers {
				req.Header.Add("Authorization", h)
			}
			got, err := ExtractBearer(req)
			if tc.wantErr != nil {
				if !errors.Is(err, tc.wantErr) {
					t.Fatalf("got err=%v, want %v", err, tc.wantErr)
				}
				return
			}
			if err != nil || got != tc.want {
				t.Fatalf("got (%q, %v), want (%q, nil)", got, err, tc.want)
			}
		})
	}
}

func TestDevSignerMintVerifyAndTamper(t *testing.T) {
	t.Parallel()

	now := time.Unix(1770000000, 0)
	opts := DevOptions{
		Issuer:   "retard-dev",
		Audience: []string{"retard-api"},
		TTL:      15 * time.Minute,
		Now:      func() time.Time { return now },
	}
	signer, err := NewDevSigner([]byte("local-dev-secret"), opts)
	if err != nil {
		t.Fatalf("NewDevSigner: %v", err)
	}
	tok, err := signer.Mint("dev-user-1", "brian@example.com", true, 3)
	if err != nil {
		t.Fatalf("Mint: %v", err)
	}

	// Deterministic HKDF: second instance with same secret verifies the token.
	verifier, err := NewDevSigner([]byte("local-dev-secret"), opts)
	if err != nil {
		t.Fatalf("NewDevSigner second: %v", err)
	}
	id, err := verifier.Verify(t.Context(), tok)
	if err != nil {
		t.Fatalf("Verify: %v", err)
	}
	if id.Subject != "dev-user-1" || id.Email != "brian@example.com" || !id.EmailVerified || id.TokenVersion != 3 {
		t.Fatalf("unexpected identity: %+v", id)
	}

	// Alg:none attack must be rejected.
	parts := strings.Split(tok, ".")
	algNoneHeader := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"none","typ":"JWT"}`))
	if _, err := verifier.Verify(t.Context(), algNoneHeader+"."+parts[1]+"."); err == nil {
		t.Fatal("expected alg:none token to fail")
	}

	// Wrong secret must fail.
	other, err := NewDevSigner([]byte("different-secret"), opts)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := other.Verify(t.Context(), tok); err == nil {
		t.Fatal("expected token from wrong secret to fail")
	}

	// Ephemeral empty secret must mint/verify on same instance and fail on another.
	eph, err := NewDevSigner(nil, opts)
	if err != nil {
		t.Fatalf("ephemeral NewDevSigner: %v", err)
	}
	ephTok, err := eph.Mint("dev-user-2", "d@example.com", true, 1)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := eph.Verify(t.Context(), ephTok); err != nil {
		t.Fatalf("ephemeral verify failed: %v", err)
	}
	if _, err := verifier.Verify(t.Context(), ephTok); err == nil {
		t.Fatal("expected ephemeral token to fail on fixed-secret verifier")
	}

	// Expired token must fail.
	late := opts
	late.Now = func() time.Time { return now.Add(20 * time.Minute) }
	expiredCheck, err := NewDevSigner([]byte("local-dev-secret"), late)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := expiredCheck.Verify(t.Context(), tok); err == nil {
		t.Fatal("expected expired token to fail")
	}
}

func TestWrapMethodPolicies(t *testing.T) {
	t.Parallel()

	signer, err := NewDevSigner([]byte("wrap-secret"), DevOptions{Issuer: "retard-dev", Audience: []string{"api"}})
	if err != nil {
		t.Fatal(err)
	}
	adminTok, err := signer.Mint("sub-admin", "admin@example.com", true, 1)
	if err != nil {
		t.Fatal(err)
	}
	memberTok, err := signer.Mint("sub-member", "member@example.com", true, 1)
	if err != nil {
		t.Fatal(err)
	}
	blockedTok, err := signer.Mint("sub-blocked", "blocked@example.com", true, 1)
	if err != nil {
		t.Fatal(err)
	}

	resolver := ResolverFunc[testActor](func(_ context.Context, id Identity) (testActor, error) {
		switch id.Subject {
		case "sub-admin":
			return testActor{ID: "u1", Role: "admin"}, nil
		case "sub-member":
			return testActor{ID: "u2", Role: "user"}, nil
		case "sub-blocked":
			return testActor{}, ErrForbidden
		default:
			return testActor{}, ErrUnauthenticated
		}
	})
	roleFn := func(a testActor) string { return a.Role }

	okHandler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		actor, ok := ActorFromContext[testActor](r.Context())
		if !ok {
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(actor.ID + ":" + actor.Role))
	})

	publicHandler := Wrap(MethodPolicy[testActor]{Public: true}, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	adminHandler := Wrap(MethodPolicy[testActor]{
		Roles:    []string{"admin"},
		RoleFunc: roleFn,
		Verifier: signer,
		Resolver: resolver,
	}, okHandler)

	// Public route allows anonymous access.
	rec := httptest.NewRecorder()
	publicHandler.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/health", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("public status = %d, want 200", rec.Code)
	}

	// Missing Bearer -> 401 + WWW-Authenticate: Bearer.
	rec = httptest.NewRecorder()
	adminHandler.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/api/users", nil))
	if rec.Code != http.StatusUnauthorized || rec.Header().Get("WWW-Authenticate") != "Bearer" {
		t.Fatalf("unauthenticated = (%d, %q), want (401, Bearer)", rec.Code, rec.Header().Get("WWW-Authenticate"))
	}

	// Member token -> 403 Forbidden.
	req := httptest.NewRequest(http.MethodPost, "/api/users", nil)
	req.Header.Set("Authorization", "Bearer "+memberTok)
	rec = httptest.NewRecorder()
	adminHandler.ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("member status = %d, want 403", rec.Code)
	}

	// Blocked resolver -> 403 Forbidden.
	req = httptest.NewRequest(http.MethodPost, "/api/users", nil)
	req.Header.Set("Authorization", "Bearer "+blockedTok)
	rec = httptest.NewRecorder()
	adminHandler.ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("blocked status = %d, want 403", rec.Code)
	}

	// Admin token -> 200 OK with actor in context.
	req = httptest.NewRequest(http.MethodPost, "/api/users", nil)
	req.Header.Set("Authorization", "Bearer "+adminTok)
	rec = httptest.NewRecorder()
	adminHandler.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK || rec.Body.String() != "u1:admin" {
		t.Fatalf("admin = (%d, %q), want (200, u1:admin)", rec.Code, rec.Body.String())
	}
}
