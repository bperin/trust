package users

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"slices"
	"sync"
	"testing"
)

// TestRoleCapabilityChangeTakesEffectImmediately removes and restores
// series:read on the viewer role and expects existing tokens to follow each
// change without rebuilding Auth.
func TestRoleCapabilityChangeTakesEffectImmediately(t *testing.T) {
	fx := openRBACFixture(t)
	viewerTokens := setupLiveViewers(t, fx)
	removeViewerRead(t, fx, viewerTokens)
	restoreViewerRead(t, fx, viewerTokens)
}

func setupLiveViewers(t *testing.T, fx *rbacFixture) []string {
	t.Helper()
	secondViewer := decodeUserResponse(t, fx.mustRequest(t, http.MethodPost, "/api/users", fx.adminToken,
		mustJSON(t, CreateUserRequest{Email: "viewer2@example.test", Password: "viewer2-secret", Role: "viewer"}), http.StatusCreated))
	viewer2Token := fx.loginToken(t, secondViewer.Email, "viewer2-secret")
	viewerTokens := []string{fx.viewerToken, viewer2Token}
	for i, token := range viewerTokens {
		if got := fx.request(t, http.MethodGet, "/api/series", token, "").Status; got != http.StatusOK {
			t.Fatalf("viewer %d baseline GET /api/series status = %d, want 200", i, got)
		}
	}
	return viewerTokens
}

func removeViewerRead(t *testing.T, fx *rbacFixture, viewerTokens []string) {
	t.Helper()
	fx.mustRequest(t, http.MethodPut, "/api/roles/viewer", fx.adminToken,
		mustJSON(t, UpsertRoleRequest{Admin: "admin", Capabilities: []string{}}), http.StatusOK)
	for i, token := range viewerTokens {
		if got := fx.request(t, http.MethodGet, "/api/series", token, "").Status; got != http.StatusForbidden {
			t.Errorf("viewer %d existing token after capability removal GET /api/series status = %d, want 403", i, got)
		}
		perms := decodePermissionsResponse(t, fx.request(t, http.MethodGet, "/api/auth/permissions", token, ""))
		if len(perms.Capabilities) != 0 {
			t.Errorf("viewer %d permissions after removal = %v, want empty", i, perms.Capabilities)
		}
		if got := fx.request(t, http.MethodGet, "/api/auth/me", token, "").Status; got != http.StatusOK {
			t.Errorf("viewer %d GET /api/auth/me after removal status = %d, want 200", i, got)
		}
	}
	relogin := fx.loginToken(t, fx.viewer.Email, authTestPassword)
	if got := fx.request(t, http.MethodGet, "/api/series", relogin, "").Status; got != http.StatusForbidden {
		t.Errorf("fresh login after capability removal GET /api/series status = %d, want 403", got)
	}
	if got := fx.request(t, http.MethodGet, "/api/series", fx.adminToken, "").Status; got != http.StatusOK {
		t.Errorf("admin GET /api/series after viewer capability removal status = %d, want 200", got)
	}
}

func restoreViewerRead(t *testing.T, fx *rbacFixture, viewerTokens []string) {
	t.Helper()
	fx.mustRequest(t, http.MethodPut, "/api/roles/viewer", fx.adminToken,
		mustJSON(t, UpsertRoleRequest{Admin: "admin", Capabilities: []string{"series:read"}}), http.StatusOK)
	tokens := append(slices.Clone(viewerTokens), fx.loginToken(t, fx.viewer.Email, authTestPassword))
	for i, token := range tokens {
		if got := fx.request(t, http.MethodGet, "/api/series", token, "").Status; got != http.StatusOK {
			t.Errorf("viewer token %d after capability restore GET /api/series status = %d, want 200", i, got)
		}
		perms := decodePermissionsResponse(t, fx.request(t, http.MethodGet, "/api/auth/permissions", token, ""))
		if got, want := perms.Capabilities, []string{"series:read"}; !slices.Equal(got, want) {
			t.Errorf("viewer token %d permissions after restore = %v, want %v", i, got, want)
		}
	}
}

// TestNewRoleAssignedAfterStartupWorks creates a role, assigns it, and expects
// the new holder to pass capability gates on the running server.
func TestNewRoleAssignedAfterStartupWorks(t *testing.T) {
	fx := openRBACFixture(t)
	fx.mustRequest(t, http.MethodPut, "/api/roles/fresh", fx.adminToken,
		mustJSON(t, UpsertRoleRequest{Admin: "admin", Capabilities: []string{string(ScopeUsersRead)}}), http.StatusOK)
	freshUser := decodeUserResponse(t, fx.mustRequest(t, http.MethodPost, "/api/users", fx.adminToken,
		mustJSON(t, CreateUserRequest{Email: "fresh-role@example.test", Password: "fresh-secret", Role: "fresh"}), http.StatusCreated))
	freshToken := fx.loginToken(t, freshUser.Email, "fresh-secret")

	if got := fx.request(t, http.MethodGet, "/api/users", freshToken, "").Status; got != http.StatusOK {
		t.Errorf("new role GET /api/users status = %d, want 200", got)
	}
	if got := fx.request(t, http.MethodGet, "/api/users/"+fx.admin.ID, freshToken, "").Status; got != http.StatusOK {
		t.Errorf("new role GET /api/users/{id} status = %d, want 200", got)
	}
	me := fx.mustRequest(t, http.MethodGet, "/api/auth/me", freshToken, "", http.StatusOK)
	if got := decodeMeUser(t, me).Role; got != "fresh" {
		t.Errorf("new role me role = %q, want fresh", got)
	}
	perms := decodePermissionsResponse(t, fx.mustRequest(t, http.MethodGet, "/api/auth/permissions", freshToken, "", http.StatusOK))
	if got, want := perms.Capabilities, []string{string(ScopeUsersRead)}; !slices.Equal(got, want) {
		t.Errorf("new role capabilities = %v, want %v", got, want)
	}
	if !slices.Contains(perms.Available, string(ScopeUsersRead)) {
		t.Errorf("new role available = %v, want users:read advertised", perms.Available)
	}
}

// TestDeletedRoleLeavesLiveTreeImmediately checks that deleting an unused role
// updates the live tree at once and that an in-use role still cannot be deleted.
func TestDeletedRoleLeavesLiveTreeImmediately(t *testing.T) {
	fx := openRBACFixture(t)
	fx.mustRequest(t, http.MethodPut, "/api/roles/temp", fx.adminToken,
		mustJSON(t, UpsertRoleRequest{Admin: "admin", Capabilities: []string{"users:read"}}), http.StatusOK)
	if !fx.auth.AllowsRoles([]string{"temp"}, "users:read") {
		t.Fatal("new temp role not live after PUT")
	}
	fx.mustRequest(t, http.MethodDelete, "/api/roles/viewer", fx.adminToken, "", http.StatusConflict)
	if got := fx.request(t, http.MethodGet, "/api/series", fx.viewerToken, "").Status; got != http.StatusOK {
		t.Errorf("viewer GET /api/series after refused role delete status = %d, want 200", got)
	}
	fx.mustRequest(t, http.MethodDelete, "/api/roles/temp", fx.adminToken, "", http.StatusNoContent)
	if fx.auth.Capabilities("temp") != nil || fx.auth.AllowsRoles([]string{"temp"}, "users:read") {
		t.Errorf("deleted temp role still live: capabilities = %v", fx.auth.Capabilities("temp"))
	}
}

// TestWildcardSelfAssignmentRequiresTreeAuthority replaces the old users:write
// wildcard escalation path. The operator cannot upsert a role or assign itself
// a new one, and a caller in a "*" role only receives read capabilities:
// management authority comes from the admin tree alone.
func TestWildcardSelfAssignmentRequiresTreeAuthority(t *testing.T) {
	fx := openRBACFixture(t)
	beforeRoles := roleShapes(t, fx.env.store)
	fx.mustRequest(t, http.MethodPut, "/api/roles/operator-wild", fx.operatorToken,
		mustJSON(t, UpsertRoleRequest{Admin: "admin", Capabilities: []string{"*", "made:up"}}), http.StatusForbidden)
	fx.mustRequest(t, http.MethodPatch, "/api/users/"+fx.operator.ID, fx.operatorToken,
		mustJSON(t, UpdateUserRequest{Role: attackPtr("operator-wild")}), http.StatusForbidden)
	if got := roleShapes(t, fx.env.store); !slices.Equal(got, beforeRoles) {
		t.Errorf("operator wildcard attempts changed roles = %v, want %v", got, beforeRoles)
	}

	fx.mustRequest(t, http.MethodPut, "/api/roles/wild", fx.adminToken,
		mustJSON(t, UpsertRoleRequest{Admin: "admin", Capabilities: []string{"*", "made:up"}}), http.StatusOK)
	wildUser := decodeUserResponse(t, fx.mustRequest(t, http.MethodPost, "/api/users", fx.adminToken,
		mustJSON(t, CreateUserRequest{Email: "wild-attack@example.test", Password: "wild-secret", Role: "wild"}), http.StatusCreated))
	token := fx.loginToken(t, wildUser.Email, "wild-secret")
	assertWildcardReadsButCannotManage(t, fx.server.URL, token, fx.viewer.ID)
}

func assertWildcardReadsButCannotManage(t *testing.T, baseURL, token, viewerID string) {
	t.Helper()
	for _, path := range []string{"/api/users", "/api/roles", "/api/series", "/api/users/" + viewerID} {
		if got := doAuthRequest(t, http.MethodGet, baseURL+path, token, "").Status; got != http.StatusOK {
			t.Errorf("wildcard GET %s status = %d, want 200", path, got)
		}
	}
	denied := []struct {
		method string
		path   string
		body   string
	}{
		{http.MethodPut, "/api/roles/wild-spawned", `{"admin":"admin","capabilities":[]}`},
		{http.MethodPut, "/api/roles/wild", `{"admin":"admin","capabilities":[]}`},
		{http.MethodPatch, "/api/users/" + viewerID, `{"displayName":"Defaced"}`},
		{http.MethodDelete, "/api/users/" + viewerID, ""},
	}
	for _, tc := range denied {
		if got := doAuthRequest(t, tc.method, baseURL+tc.path, token, tc.body).Status; got != http.StatusForbidden {
			t.Errorf("wildcard %s %s status = %d, want 403", tc.method, tc.path, got)
		}
	}
	perms := decodePermissionsResponse(t, doAuthRequest(t, http.MethodGet, baseURL+"/api/auth/permissions", token, ""))
	wantCaps := []string{"*", "made:up"}
	if !slices.Equal(perms.Capabilities, wantCaps) {
		t.Errorf("wildcard capabilities = %v, want %v", perms.Capabilities, wantCaps)
	}
	if !slices.Equal(perms.Available, allGrantedCapabilities()) {
		t.Errorf("available scopes = %v, want declared %v", perms.Available, allGrantedCapabilities())
	}
}

// TestNamespaceWildcardGrantsOnlyItsNamespace checks that "users:*" satisfies
// users:read but not unrelated scopes or management, and that the unknown
// "made:up" capability grants nothing.
func TestNamespaceWildcardGrantsOnlyItsNamespace(t *testing.T) {
	fx := openRBACFixture(t)
	fx.mustRequest(t, http.MethodPut, "/api/roles/ns-wild", fx.adminToken,
		mustJSON(t, UpsertRoleRequest{Admin: "admin", Capabilities: []string{"users:*", "made:up"}}), http.StatusOK)
	user := decodeUserResponse(t, fx.mustRequest(t, http.MethodPost, "/api/users", fx.adminToken,
		mustJSON(t, CreateUserRequest{Email: "ns-wild@example.test", Password: "ns-wild-secret", Role: "ns-wild"}), http.StatusCreated))
	token := fx.loginToken(t, user.Email, "ns-wild-secret")

	allowed := []string{"/api/users", "/api/roles", "/api/users/" + fx.admin.ID}
	for _, path := range allowed {
		if got := fx.request(t, http.MethodGet, path, token, "").Status; got != http.StatusOK {
			t.Errorf("users:* role GET %s status = %d, want 200", path, got)
		}
	}
	denied := []string{"/api/series", "/api/search?q=test", "/api/correlations"}
	for _, path := range denied {
		if got := fx.request(t, http.MethodGet, path, token, "").Status; got != http.StatusForbidden {
			t.Errorf("users:* role GET %s status = %d, want 403", path, got)
		}
	}
	// Capabilities never authorize management: a users:* role under admin cannot
	// create a role or edit another role.
	if got := fx.request(t, http.MethodPut, "/api/roles/ns-made", token,
		`{"admin":"admin","capabilities":[]}`).Status; got != http.StatusForbidden {
		t.Errorf("users:* role PUT /api/roles status = %d, want 403", got)
	}
}

// TestRootCapabilityStripKeepsTreeAuthority proves a root holder keeps role
// management while its capability-driven reads follow the live tree.
func TestRootCapabilityStripKeepsTreeAuthority(t *testing.T) {
	fx := openRBACFixture(t)
	stripRootCapabilities(t, fx)
	assertRootReadsStripped(t, fx)
	restoreRootReadScope(t, fx)
	assertRootReadsRestored(t, fx)
	assertNoUsersWriteCapability(t, fx.env)
}

func stripRootCapabilities(t *testing.T, fx *rbacFixture) {
	t.Helper()
	fx.mustRequest(t, http.MethodPut, "/api/roles/admin", fx.adminToken, `{"admin":"","capabilities":[]}`, http.StatusOK)
}

func assertRootReadsStripped(t *testing.T, fx *rbacFixture) {
	t.Helper()
	if got := fx.request(t, http.MethodGet, "/api/users", fx.adminToken, "").Status; got != http.StatusForbidden {
		t.Errorf("root GET /api/users after capability strip status = %d, want 403", got)
	}
	if got := fx.request(t, http.MethodGet, "/api/auth/me", fx.adminToken, "").Status; got != http.StatusOK {
		t.Errorf("root GET /api/auth/me status = %d, want 200 (still authenticated)", got)
	}
}

func restoreRootReadScope(t *testing.T, fx *rbacFixture) {
	t.Helper()
	fx.mustRequest(t, http.MethodPut, "/api/roles/admin", fx.adminToken,
		`{"admin":"","capabilities":["users:read"]}`, http.StatusOK)
}

func assertRootReadsRestored(t *testing.T, fx *rbacFixture) {
	t.Helper()
	if got := fx.request(t, http.MethodGet, "/api/users", fx.adminToken, "").Status; got != http.StatusOK {
		t.Errorf("root GET /api/users after capability restore status = %d, want 200", got)
	}
}

func assertNoUsersWriteCapability(t *testing.T, env *testEnv) {
	t.Helper()
	roles, err := env.store.ListRoles(t.Context())
	if err != nil {
		t.Fatalf("ListRoles: %v", err)
	}
	for _, role := range roles {
		if slices.Contains(role.Capabilities, "users:write") {
			t.Errorf("role %q still grants users:write", role.Name)
		}
	}
}

// TestReloadRolesConcurrentWithRequests flips the viewer role while existing
// tokens hit the middleware and the tree is reloaded concurrently.
func TestReloadRolesConcurrentWithRequests(t *testing.T) {
	fx := openRBACFixture(t)
	ctx := t.Context()
	errCh := make(chan error, 32)
	report := func(err error) {
		select {
		case errCh <- err:
		default:
		}
	}

	stop := make(chan struct{})
	var readers sync.WaitGroup
	for i := 0; i < 4; i++ {
		readers.Add(1)
		go func() {
			defer readers.Done()
			probeViewerReads(ctx, fx, stop, report)
		}()
	}

	var writers sync.WaitGroup
	for i := 0; i < 3; i++ {
		writers.Add(1)
		go func(i int) {
			defer writers.Done()
			flipViewerRole(ctx, fx, i, report)
		}(i)
	}
	writers.Wait()
	close(stop)
	readers.Wait()
	close(errCh)
	for err := range errCh {
		t.Error(err)
	}

	fx.mustRequest(t, http.MethodPut, "/api/roles/viewer", fx.adminToken,
		mustJSON(t, UpsertRoleRequest{Admin: "admin", Capabilities: []string{"series:read"}}), http.StatusOK)
	fx.mustRequest(t, http.MethodGet, "/api/series", fx.viewerToken, "", http.StatusOK)
}

func probeViewerReads(ctx context.Context, fx *rbacFixture, stop <-chan struct{}, report func(error)) {
	for {
		select {
		case <-stop:
			return
		default:
		}
		status, err := probeSeriesRequest(ctx, fx.server.URL, fx.viewerToken)
		if err != nil {
			report(err)
			return
		}
		if status != http.StatusOK && status != http.StatusForbidden {
			report(fmt.Errorf("GET /api/series during reload status = %d, want 200 or 403", status))
			return
		}
		_ = fx.auth.Capabilities("viewer")
		_ = fx.auth.CanManage("admin", "viewer")
		_ = fx.auth.AllowsRoles([]string{"viewer"}, "series:read")
	}
}

func probeSeriesRequest(ctx context.Context, baseURL, token string) (int, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, baseURL+"/api/series", nil)
	if err != nil {
		return 0, err
	}
	req.Header.Set("Authorization", "Bearer "+token)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return 0, err
	}
	_, readErr := io.Copy(io.Discard, resp.Body)
	closeErr := resp.Body.Close()
	if err := errors.Join(readErr, closeErr); err != nil {
		return 0, err
	}
	return resp.StatusCode, nil
}

func flipViewerRole(ctx context.Context, fx *rbacFixture, worker int, report func(error)) {
	for n := 0; n < 8; n++ {
		caps := []string{"series:read"}
		if (worker+n)%2 == 1 {
			caps = []string{}
		}
		if _, err := fx.env.store.UpsertRole(ctx, Role{Name: "viewer", Admin: "admin", Capabilities: caps}); err != nil {
			report(fmt.Errorf("concurrent UpsertRole: %w", err))
			return
		}
		if err := fx.auth.ReloadRoles(ctx); err != nil {
			report(fmt.Errorf("concurrent ReloadRoles: %w", err))
			return
		}
	}
}
