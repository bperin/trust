package users

import (
	"net/http"
	"strings"
	"testing"
)

// TestRenounceSelfDisablesAndRevokesToken covers OZ-style self-renounce: the
// caller locks its own account, the audit event records the actor as the caller,
// the old token is rejected, and the account can no longer log in.
func TestRenounceSelfDisablesAndRevokesToken(t *testing.T) {
	fx := openRBACFixture(t)
	before := storedUser(t, fx.env.store, fx.viewer.ID)
	res := fx.request(t, http.MethodPost, "/api/auth/renounce", fx.viewerToken, "")
	if res.Status != http.StatusNoContent {
		t.Fatalf("POST /api/auth/renounce status = %d, want 204: %s", res.Status, res.Body)
	}
	if len(res.Body) != 0 {
		t.Errorf("renounce response body = %q, want empty", res.Body)
	}
	after := storedUser(t, fx.env.store, fx.viewer.ID)
	if after.Status != string(StatusDisabled) {
		t.Errorf("renounced status = %q, want disabled", after.Status)
	}
	if after.AuthVersion <= before.AuthVersion {
		t.Errorf("renounced auth_version = %d, want > %d", after.AuthVersion, before.AuthVersion)
	}
	events := listEvents(t, fx.env.store, fx.viewer.ID)
	if len(events) == 0 {
		t.Fatal("renounce wrote no audit event")
	}
	wantDetail := `{"from":"active","role":"viewer","to":"disabled"}`
	assertEvent(t, events[len(events)-1], EventRenounced, fx.viewer.ID, wantDetail)
	if got := fx.request(t, http.MethodGet, "/api/auth/me", fx.viewerToken, "").Status; got != http.StatusForbidden {
		t.Errorf("renounced token on /api/auth/me status = %d, want 403", got)
	}
	fx.expectLoginStatus(t, fx.viewer.Email, authTestPassword, http.StatusUnauthorized)
}

// TestRenounceIsSelfOnly proves the endpoint ignores any target parameter: only
// the authenticated caller is locked, never another account.
func TestRenounceIsSelfOnly(t *testing.T) {
	fx := openRBACFixture(t)
	res := fx.request(t, http.MethodPost, "/api/auth/renounce?id="+fx.admin.ID, fx.viewerToken, "")
	if res.Status != http.StatusNoContent {
		t.Fatalf("POST /api/auth/renounce status = %d, want 204: %s", res.Status, res.Body)
	}
	if got := storedUser(t, fx.env.store, fx.viewer.ID); got.Status != string(StatusDisabled) {
		t.Errorf("caller status = %q, want disabled", got.Status)
	}
	if got := storedUser(t, fx.env.store, fx.admin.ID); got.Status != string(StatusActive) {
		t.Errorf("targeted admin status = %q, want active (self-only renounce)", got.Status)
	}
}

// TestRenounceRefusesLastActiveRootAdmin pins the last-admin guard on renounce.
func TestRenounceRefusesLastActiveRootAdmin(t *testing.T) {
	fx := openRBACFixture(t)
	res := fx.request(t, http.MethodPost, "/api/auth/renounce", fx.adminToken, "")
	if res.Status != http.StatusConflict {
		t.Fatalf("sole root admin renounce status = %d, want 409: %s", res.Status, res.Body)
	}
	if !strings.Contains(string(res.Body), "cannot remove the last active admin") {
		t.Errorf("409 body = %s, want the last-active-admin message", res.Body)
	}
	if got := storedUser(t, fx.env.store, fx.admin.ID); got.Status != string(StatusActive) {
		t.Errorf("sole root admin status after refused renounce = %q, want active", got.Status)
	}
	if got := fx.request(t, http.MethodGet, "/api/auth/me", fx.adminToken, "").Status; got != http.StatusOK {
		t.Errorf("sole root admin token after refused renounce status = %d, want 200", got)
	}
}

// TestRenounceAdminSelfWithSecondRoot proves an admin may renounce itself once
// another active root admin exists; the remaining root admin keeps working.
func TestRenounceAdminSelfWithSecondRoot(t *testing.T) {
	fx := openRBACFixture(t)
	second := mustCreateUser(t, fx.env.store, CreateUserParams{
		Email: "admin2-renounce@example.test", PasswordHash: mustHashPassword(t, authTestPassword), Role: "admin",
	})
	secondToken := fx.loginToken(t, second.Email, authTestPassword)
	res := fx.request(t, http.MethodPost, "/api/auth/renounce", fx.adminToken, "")
	if res.Status != http.StatusNoContent {
		t.Fatalf("admin self-renounce with second root status = %d, want 204: %s", res.Status, res.Body)
	}
	if got := storedUser(t, fx.env.store, fx.admin.ID); got.Status != string(StatusDisabled) {
		t.Errorf("renounced admin status = %q, want disabled", got.Status)
	}
	if got := fx.request(t, http.MethodGet, "/api/auth/me", fx.adminToken, "").Status; got != http.StatusForbidden {
		t.Errorf("renounced admin token on /api/auth/me status = %d, want 403", got)
	}
	if got := fx.request(t, http.MethodGet, "/api/users", secondToken, "").Status; got != http.StatusOK {
		t.Errorf("remaining root admin GET /api/users status = %d, want 200", got)
	}
}

// TestRenounceRequiresBearer pins the bearer-only security declaration.
func TestRenounceRequiresBearer(t *testing.T) {
	fx := openRBACFixture(t)
	for _, token := range []string{"", "not-a-jwt"} {
		res := fx.request(t, http.MethodPost, "/api/auth/renounce", token, "")
		if res.Status != http.StatusUnauthorized {
			t.Fatalf("unauthenticated renounce (token %q) status = %d, want 401: %s", token, res.Status, res.Body)
		}
		assertChallenge(t, res, true)
	}
	if got := storedUser(t, fx.env.store, fx.viewer.ID); got.Status != string(StatusActive) {
		t.Errorf("viewer status after unauthenticated renounce = %q, want active", got.Status)
	}
}
