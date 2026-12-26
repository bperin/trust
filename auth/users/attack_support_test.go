package users

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
)

// attackRestartAuth simulates a process restart: it rebuilds the Auth layer
// (and therefore its RoleSet snapshot) from the live role table and serves a
// new HTTP server over the same store. Tokens remain valid because the signing
// secret and user auth_version are unchanged.
func attackRestartAuth(t *testing.T, env *testEnv) (*Auth, *httptest.Server) {
	t.Helper()
	auth, err := NewAuth(t.Context(), env.store, testAuthConfig())
	if err != nil {
		t.Fatalf("NewAuth after role change: %v", err)
	}
	server := newAuthTestServer(t, auth)
	return auth, server
}

func attackPtr[T any](value T) *T {
	return &value
}

// loginAttackToken logs in against an explicitly supplied server URL (used by
// tests that run more than one Auth snapshot over the same store).
func loginAttackToken(t *testing.T, serverURL, email, rawPassword string) string {
	t.Helper()
	res := doAuthRequest(t, http.MethodPost, serverURL+"/api/auth/login", "",
		mustJSON(t, LoginRequest{Email: email, Password: rawPassword}))
	if res.Status != http.StatusOK {
		t.Fatalf("POST /api/auth/login for %q status = %d: %s", email, res.Status, res.Body)
	}
	var payload LoginResponse
	if err := json.Unmarshal(res.Body, &payload); err != nil {
		t.Fatalf("decode login response: %v", err)
	}
	if payload.Token == "" {
		t.Fatalf("login %q returned an empty token", email)
	}
	return payload.Token
}

func decodeMeUser(t *testing.T, res authHTTPResult) UserView {
	t.Helper()
	var payload MeResponse
	if err := json.Unmarshal(res.Body, &payload); err != nil {
		t.Fatalf("decode me response: %v: %s", err, res.Body)
	}
	return payload.User
}
