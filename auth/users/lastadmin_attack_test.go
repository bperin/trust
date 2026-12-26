package users

import (
	"context"
	"io"
	"net/http"
	"sort"
	"strings"
	"sync"
	"testing"
)

// TestLastAdminGuardViaAPI attacks the single remaining root admin through
// PATCH role, PATCH status, combined PATCH, and DELETE. A root admin reaches the
// guard and gets 409; callers outside the tree (the former users:write
// operator, viewer, auditor) get 403 before the guard. Self-targeted admin
// requests are blocked the same way.
func TestLastAdminGuardViaAPI(t *testing.T) {
	fx := openRBACFixture(t)
	store := fx.env.store
	adminPath := "/api/users/" + fx.admin.ID

	cases := []struct {
		name       string
		method     string
		path       string
		token      string
		body       string
		wantStatus int
	}{
		{"operator without tree authority gets 403 on role demotion", http.MethodPatch, adminPath, fx.operatorToken, `{"role":"viewer"}`, http.StatusForbidden},
		{"operator without tree authority gets 403 on disable", http.MethodPatch, adminPath, fx.operatorToken, `{"status":"disabled"}`, http.StatusForbidden},
		{"operator without tree authority gets 403 on delete", http.MethodDelete, adminPath, fx.operatorToken, "", http.StatusForbidden},
		{"operator without tree authority gets 403 on combined patch", http.MethodPatch, adminPath, fx.operatorToken, `{"role":"viewer","status":"disabled"}`, http.StatusForbidden},
		{"admin self-demote is blocked", http.MethodPatch, adminPath, fx.adminToken, `{"role":"viewer"}`, http.StatusConflict},
		{"admin self-disable is blocked", http.MethodPatch, adminPath, fx.adminToken, `{"status":"disabled"}`, http.StatusConflict},
		{"admin self-delete is blocked", http.MethodDelete, adminPath, fx.adminToken, "", http.StatusConflict},
		{"viewer outside the tree is forbidden", http.MethodPatch, adminPath, fx.viewerToken, `{"role":"viewer"}`, http.StatusForbidden},
		{"auditor outside the tree is forbidden", http.MethodDelete, adminPath, fx.auditorToken, "", http.StatusForbidden},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			res := fx.request(t, tc.method, tc.path, tc.token, tc.body)
			if got := res.Status; got != tc.wantStatus {
				t.Fatalf("%s %s status = %d, want %d: %s", tc.method, tc.path, got, tc.wantStatus, res.Body)
			}
			if tc.wantStatus == http.StatusConflict && !strings.Contains(string(res.Body), "last active admin") {
				t.Errorf("409 body did not identify the last-admin guard: %s", res.Body)
			}
			if tc.wantStatus == http.StatusForbidden {
				assertChallenge(t, res, false)
			}
			attackAssertNoSecretLeak(t, res, "test-jwt-secret", authTestPassword, fx.admin.PasswordHash, fx.adminToken)
		})
	}

	still := storedUser(t, store, fx.admin.ID)
	if still.Role != "admin" || still.Status != string(StatusActive) {
		t.Errorf("last admin after guarded requests = role %q status %q, want admin/active", still.Role, still.Status)
	}
	if got := activeRootUsers(t, store, "admin"); got != 1 {
		t.Errorf("active root admins = %d, want 1", got)
	}
}

// TestLastAdminSelfDemoteAllowedWithSecondAdmin covers the two-admin handoff:
// with a second active admin, the first admin may demote itself; the second is
// then the last admin and every self-removal or demotion path returns 409.
func TestLastAdminSelfDemoteAllowedWithSecondAdmin(t *testing.T) {
	fx := openRBACFixture(t)
	store := fx.env.store
	second := mustCreateUser(t, store, CreateUserParams{
		Email: "admin2-attack@example.test", PasswordHash: mustHashPassword(t, authTestPassword), Role: "admin",
	})
	secondToken := fx.loginToken(t, second.Email, authTestPassword)

	demote := fx.mustRequest(t, http.MethodPatch, "/api/users/"+fx.admin.ID, fx.adminToken, `{"role":"viewer"}`, http.StatusOK)
	if got := decodeUserResponse(t, demote).Role; got != "viewer" {
		t.Errorf("first admin role after self-demote = %q, want viewer", got)
	}
	if got := activeRootUsers(t, store, "admin"); got != 1 {
		t.Fatalf("active root admins after self-demote = %d, want 1", got)
	}
	if got := fx.request(t, http.MethodGet, "/api/auth/me", fx.adminToken, "").Status; got != http.StatusForbidden {
		t.Errorf("demoted admin's old token on /api/auth/me status = %d, want 403 (auth_version bumped)", got)
	}

	secondPath := "/api/users/" + second.ID
	blocked := []struct {
		name   string
		method string
		body   string
	}{
		{"last admin self-demote", http.MethodPatch, `{"role":"viewer"}`},
		{"last admin self-disable", http.MethodPatch, `{"status":"disabled"}`},
		{"last admin self-delete", http.MethodDelete, ""},
	}
	for _, tc := range blocked {
		t.Run(tc.name, func(t *testing.T) {
			res := fx.request(t, tc.method, secondPath, secondToken, tc.body)
			if got := res.Status; got != http.StatusConflict {
				t.Fatalf("%s %s status = %d, want 409: %s", tc.method, secondPath, got, res.Body)
			}
		})
	}
	remaining := storedUser(t, store, second.ID)
	if remaining.Role != "admin" || remaining.Status != string(StatusActive) {
		t.Errorf("second admin after blocked requests = role %q status %q, want admin/active", remaining.Role, remaining.Status)
	}

	// The demoted former admin is now an ordinary account and can be deleted
	// while the one remaining admin exists.
	fx.mustRequest(t, http.MethodDelete, "/api/users/"+fx.admin.ID, secondToken, "", http.StatusNoContent)
	if got := activeRootUsers(t, store, "admin"); got != 1 {
		t.Errorf("active root admins after deleting demoted account = %d, want 1", got)
	}
}

type attackConcurrentRequest struct {
	method string
	path   string
	token  string
	body   string
}

type attackAsyncResult struct {
	status int
	body   string
	err    error
}

func attackAsyncRequest(ctx context.Context, method, url, token, body string) attackAsyncResult {
	var reader io.Reader
	if body != "" {
		reader = strings.NewReader(body)
	}
	req, err := http.NewRequestWithContext(ctx, method, url, reader)
	if err != nil {
		return attackAsyncResult{err: err}
	}
	if body != "" {
		req.Header.Set("Content-Type", "application/json")
	}
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return attackAsyncResult{err: err}
	}
	defer func() {
		_ = resp.Body.Close()
	}()
	raw, err := io.ReadAll(resp.Body)
	if err != nil {
		return attackAsyncResult{err: err}
	}
	return attackAsyncResult{status: resp.StatusCode, body: string(raw)}
}

// attackRunConcurrently fires every request at the same barrier so the server
// sees them overlapping. It never calls t.Fatal from a goroutine.
func attackRunConcurrently(t *testing.T, baseURL string, requests []attackConcurrentRequest) []attackAsyncResult {
	t.Helper()
	start := make(chan struct{})
	results := make(chan attackAsyncResult, len(requests))
	var wg sync.WaitGroup
	for _, request := range requests {
		wg.Add(1)
		go func(request attackConcurrentRequest) {
			defer wg.Done()
			<-start
			results <- attackAsyncRequest(t.Context(), request.method, baseURL+request.path, request.token, request.body)
		}(request)
	}
	close(start)
	wg.Wait()
	close(results)
	out := make([]attackAsyncResult, 0, len(requests))
	for result := range results {
		out = append(out, result)
	}
	return out
}

func attackStatuses(results []attackAsyncResult) []int {
	statuses := make([]int, 0, len(results))
	for _, result := range results {
		statuses = append(statuses, result.status)
	}
	sort.Ints(statuses)
	return statuses
}

type lastAdminRaceCase struct {
	name        string
	method      string
	body        string
	wantSuccess int
}

// TestLastAdminConcurrentMutation races two mutations against the last two
// active admins (demote, disable, delete) using one admin's token for both
// requests. The advisory role-tree lock serializes the two transactions:
// exactly one succeeds and the database is left with one active root admin. The
// loser either hits the last-admin guard (409) or, when the winner bumped the
// shared token's auth_version first, is rejected as stale (403); deleting the
// actor first makes the other request's subject missing (401). Run under -race.
func TestLastAdminConcurrentMutation(t *testing.T) {
	cases := []lastAdminRaceCase{
		{"concurrent demote", http.MethodPatch, `{"role":"viewer"}`, http.StatusOK},
		{"concurrent disable", http.MethodPatch, `{"status":"disabled"}`, http.StatusOK},
		{"concurrent delete", http.MethodDelete, "", http.StatusNoContent},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			runLastAdminConcurrentMutationCase(t, tc)
		})
	}
}

func runLastAdminConcurrentMutationCase(t *testing.T, tc lastAdminRaceCase) {
	t.Helper()
	fx, second := openLastAdminRaceFixture(t)
	// A root admin may manage both root accounts; whichever request succeeds
	// first may revoke this shared token by bumping its auth_version.
	token := fx.loginToken(t, second.Email, authTestPassword)
	requests := []attackConcurrentRequest{
		{method: tc.method, path: "/api/users/" + fx.admin.ID, token: token, body: tc.body},
		{method: tc.method, path: "/api/users/" + second.ID, token: token, body: tc.body},
	}
	results := attackRunConcurrently(t, fx.server.URL, requests)
	assertLastAdminRaceResponses(t, tc, fx, second, results)
	assertLastAdminRaceState(t, fx, fx.env.store)
}

func openLastAdminRaceFixture(t *testing.T) (*rbacFixture, User) {
	t.Helper()
	fx := openRBACFixture(t)
	second := mustCreateUser(t, fx.env.store, CreateUserParams{
		Email: "admin2-race@example.test", PasswordHash: mustHashPassword(t, authTestPassword), Role: "admin",
	})
	if got := activeRootUsers(t, fx.env.store, "admin"); got != 2 {
		t.Fatalf("setup active root admins = %d, want 2", got)
	}
	return fx, second
}

func assertLastAdminRaceResponses(t *testing.T, tc lastAdminRaceCase, fx *rbacFixture, second User, results []attackAsyncResult) {
	t.Helper()
	for i, result := range results {
		if result.err != nil {
			t.Fatalf("concurrent request %d failed to complete: %v", i, result.err)
		}
		attackAssertNoSecretLeak(t, authHTTPResult{Status: result.status, Body: []byte(result.body)},
			"test-jwt-secret", authTestPassword, fx.admin.PasswordHash, second.PasswordHash, fx.operatorToken)
	}
	successes := 0
	for _, result := range results {
		if result.status == tc.wantSuccess {
			successes++
			continue
		}
		if result.status != http.StatusUnauthorized && result.status != http.StatusForbidden && result.status != http.StatusConflict {
			t.Fatalf("concurrent %s statuses = %v, want one %d and one 401, 403, or 409: %v",
				tc.name, attackStatuses(results), tc.wantSuccess, results)
		}
	}
	if successes != 1 {
		t.Errorf("successful concurrent mutations = %d, want exactly 1", successes)
	}
}

func assertLastAdminRaceState(t *testing.T, fx *rbacFixture, store *Store) {
	t.Helper()
	if got := activeRootUsers(t, store, "admin"); got != 1 {
		t.Errorf("active root admins after race = %d, want exactly 1", got)
	}
	users, err := store.ListUsers(t.Context())
	if err != nil {
		t.Fatalf("ListUsers: %v", err)
	}
	remaining := 0
	for _, user := range users {
		if user.Role == "admin" && user.Status == string(StatusActive) {
			remaining++
		}
	}
	if remaining != 1 {
		t.Errorf("remaining active admin accounts = %d, want exactly 1", remaining)
	}
	assertSingleRootRole(t, store)
}

// The role tree itself must still have exactly one root role.
func assertSingleRootRole(t *testing.T, store *Store) {
	t.Helper()
	roles, err := store.ListRoles(t.Context())
	if err != nil {
		t.Fatalf("ListRoles: %v", err)
	}
	roots := 0
	for _, role := range roles {
		if role.Admin == "" {
			roots++
		}
	}
	if roots != 1 {
		t.Errorf("root roles after race = %d, want exactly 1", roots)
	}
}

// TestLastAdminConcurrentCrossDemotion has each of the last two admins demote
// the other with its own token. Exactly one demotion succeeds; the loser either
// hits the guard (409, both requests passed the middleware before either
// committed) or its token was already revoked by the winner (403). Either way
// one active root admin remains and no 5xx is produced.
func TestLastAdminConcurrentCrossDemotion(t *testing.T) {
	fx := openRBACFixture(t)
	store := fx.env.store
	second := mustCreateUser(t, store, CreateUserParams{
		Email: "admin2-cross@example.test", PasswordHash: mustHashPassword(t, authTestPassword), Role: "admin",
	})
	secondToken := fx.loginToken(t, second.Email, authTestPassword)
	requests := []attackConcurrentRequest{
		{method: http.MethodPatch, path: "/api/users/" + second.ID, token: fx.adminToken, body: `{"role":"viewer"}`},
		{method: http.MethodPatch, path: "/api/users/" + fx.admin.ID, token: secondToken, body: `{"role":"viewer"}`},
	}
	results := attackRunConcurrently(t, fx.server.URL, requests)
	statuses := attackStatuses(results)
	if len(statuses) != 2 || statuses[0] != http.StatusOK ||
		(statuses[1] != http.StatusForbidden && statuses[1] != http.StatusConflict) {
		t.Fatalf("cross-demotion statuses = %v, want [200 403|409]: %v", statuses, results)
	}
	if got := activeRootUsers(t, store, "admin"); got != 1 {
		t.Errorf("active root admins after cross-demotion = %d, want exactly 1", got)
	}
	for _, result := range results {
		if result.status >= http.StatusInternalServerError {
			t.Errorf("cross-demotion produced a 5xx: %d %s", result.status, result.body)
		}
	}
}
