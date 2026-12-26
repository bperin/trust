package users

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"slices"
	"sort"
	"strings"
	"testing"
	"time"
)

type authFixture struct {
	env         *testEnv
	auth        *Auth
	server      *httptest.Server
	admin       User
	viewer      User
	writer      User
	adminToken  string
	viewerToken string
	writerToken string
}

type authHTTPResult struct {
	Status int
	Header http.Header
	Body   []byte
}

func doAuthRequest(t *testing.T, method, url, token, body string) authHTTPResult {
	t.Helper()
	var reader io.Reader
	if body != "" {
		reader = strings.NewReader(body)
	}
	req, err := http.NewRequestWithContext(t.Context(), method, url, reader)
	if err != nil {
		t.Fatalf("build %s %s: %v", method, url, err)
	}
	if body != "" {
		req.Header.Set("Content-Type", "application/json")
	}
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("%s %s: %v", method, url, err)
	}
	defer func() {
		if closeErr := resp.Body.Close(); closeErr != nil {
			t.Errorf("close response body: %v", closeErr)
		}
	}()
	raw, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatalf("read %s %s: %v", method, url, err)
	}
	return authHTTPResult{Status: resp.StatusCode, Header: resp.Header, Body: raw}
}

func openAuthFixture(t *testing.T) *authFixture {
	t.Helper()
	env := openTestEnv(t)
	store := env.store
	ctx := t.Context()
	mustUpsertRole(t, store, "viewer", "admin", []string{"series:read"})
	mustUpsertRole(t, store, "writer", "admin", []string{"writer:write"})
	hash := mustHashPassword(t, authTestPassword)
	admin := mustCreateUser(t, store, CreateUserParams{
		Email: "admin@example.test", DisplayName: "Ada Admin", PasswordHash: hash, Role: "admin",
	})
	viewer := mustCreateUser(t, store, CreateUserParams{
		Email: "viewer@example.test", DisplayName: "Vera Viewer", PasswordHash: hash, Role: "viewer",
	})
	writer := mustCreateUser(t, store, CreateUserParams{
		Email: "writer@example.test", DisplayName: "Wren Writer", PasswordHash: hash, Role: "writer",
	})
	auth, err := NewAuth(ctx, store, testAuthConfig())
	if err != nil {
		t.Fatalf("NewAuth: %v", err)
	}
	server := newAuthTestServer(t, auth)
	fx := &authFixture{
		env: env, auth: auth, server: server,
		admin: admin, viewer: viewer, writer: writer,
	}
	fx.adminToken = fx.loginToken(t, admin.Email, authTestPassword)
	fx.viewerToken = fx.loginToken(t, viewer.Email, authTestPassword)
	fx.writerToken = fx.loginToken(t, writer.Email, authTestPassword)
	return fx
}

func (f *authFixture) loginToken(t *testing.T, email, rawPassword string) string {
	t.Helper()
	body, err := json.Marshal(LoginRequest{Email: email, Password: rawPassword})
	if err != nil {
		t.Fatalf("encode login request: %v", err)
	}
	res := doAuthRequest(t, http.MethodPost, f.server.URL+"/api/auth/login", "", string(body))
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

func TestAuthLoginEndpoint(t *testing.T) {
	fx := openAuthFixture(t)
	disabled := mustCreateUser(t, fx.env.store, CreateUserParams{
		Email: "disabled@example.test", PasswordHash: mustHashPassword(t, authTestPassword), Role: "viewer",
	})
	if _, err := fx.env.store.UpdateUserStatus(t.Context(), disabled.ID, StatusDisabled, "test"); err != nil {
		t.Fatalf("disable user: %v", err)
	}
	viewerView := UserView{
		ID: fx.viewer.ID, Email: "viewer@example.test", DisplayName: "Vera Viewer",
		Role: "viewer", Status: string(StatusActive),
	}
	cases := []struct {
		name       string
		email      string
		password   string
		wantStatus int
		wantUser   UserView
	}{
		{"correct credentials", "viewer@example.test", authTestPassword, http.StatusOK, viewerView},
		{"normalizes email case and whitespace", "  Viewer@Example.Test ", authTestPassword, http.StatusOK, viewerView},
		{"wrong password", "viewer@example.test", "wrong-password", http.StatusUnauthorized, UserView{}},
		{"unknown email", "nobody@example.test", authTestPassword, http.StatusUnauthorized, UserView{}},
		{"disabled user", "disabled@example.test", authTestPassword, http.StatusUnauthorized, UserView{}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			body, err := json.Marshal(LoginRequest{Email: tc.email, Password: tc.password})
			if err != nil {
				t.Fatalf("encode login request: %v", err)
			}
			res := doAuthRequest(t, http.MethodPost, fx.server.URL+"/api/auth/login", "", string(body))
			if got := res.Status; got != tc.wantStatus {
				t.Fatalf("POST /api/auth/login status = %d, want %d: %s", got, tc.wantStatus, res.Body)
			}
			if tc.wantStatus != http.StatusOK {
				assertLoginRejected(t, res)
				return
			}
			assertLoginAccepted(t, fx, res, tc.wantUser)
		})
	}
}

func assertLoginRejected(t *testing.T, res authHTTPResult) {
	t.Helper()
	if bytes.Contains(res.Body, []byte(`"token"`)) {
		t.Errorf("failed login body leaked a token: %s", res.Body)
	}
}

func assertLoginAccepted(t *testing.T, fx *authFixture, res authHTTPResult, wantUser UserView) {
	t.Helper()
	var payload LoginResponse
	if err := json.Unmarshal(res.Body, &payload); err != nil {
		t.Fatalf("decode login response: %v", err)
	}
	if payload.Token == "" {
		t.Fatal("login token is empty")
	}
	if got := payload.User; got != wantUser {
		t.Errorf("login user = %+v, want %+v", got, wantUser)
	}
	if !payload.ExpiresAt.After(time.Now()) {
		t.Errorf("expiresAt = %v, want a future time", payload.ExpiresAt)
	}
	if !payload.ExpiresAt.Before(time.Now().Add(2 * time.Hour)) {
		t.Errorf("expiresAt = %v, want within the configured hour", payload.ExpiresAt)
	}
	if strings.Contains(string(res.Body), "password") {
		t.Errorf("login response leaked password material: %s", res.Body)
	}
	me := doAuthRequest(t, http.MethodGet, fx.server.URL+"/api/auth/me", payload.Token, "")
	if got := me.Status; got != http.StatusOK {
		t.Errorf("minted token on GET /api/auth/me status = %d, want 200: %s", got, me.Body)
	}
}

func assertChallenge(t *testing.T, res authHTTPResult, want bool) {
	t.Helper()
	wantHeader := ""
	if want {
		wantHeader = "Bearer"
	}
	if got := res.Header.Get("WWW-Authenticate"); got != wantHeader {
		t.Errorf("WWW-Authenticate = %q, want %q", got, wantHeader)
	}
}

func TestAuthMeEndpoint(t *testing.T) {
	fx := openAuthFixture(t)
	adminView := UserView{
		ID: fx.admin.ID, Email: "admin@example.test", DisplayName: "Ada Admin",
		Role: "admin", Status: string(StatusActive),
	}
	viewerView := UserView{
		ID: fx.viewer.ID, Email: "viewer@example.test", DisplayName: "Vera Viewer",
		Role: "viewer", Status: string(StatusActive),
	}
	cases := []struct {
		name          string
		token         string
		wantStatus    int
		wantChallenge bool
		wantUser      UserView
	}{
		{"admin caller", fx.adminToken, http.StatusOK, false, adminView},
		{"viewer caller", fx.viewerToken, http.StatusOK, false, viewerView},
		{"no token", "", http.StatusUnauthorized, true, UserView{}},
		{"invalid token", "not-a-jwt", http.StatusUnauthorized, true, UserView{}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			res := doAuthRequest(t, http.MethodGet, fx.server.URL+"/api/auth/me", tc.token, "")
			if got := res.Status; got != tc.wantStatus {
				t.Fatalf("GET /api/auth/me status = %d, want %d: %s", got, tc.wantStatus, res.Body)
			}
			if tc.wantStatus != http.StatusOK {
				assertChallenge(t, res, tc.wantChallenge)
				return
			}
			var body MeResponse
			if err := json.Unmarshal(res.Body, &body); err != nil {
				t.Fatalf("decode me response: %v", err)
			}
			if got := body.User; got != tc.wantUser {
				t.Errorf("me user = %+v, want %+v", got, tc.wantUser)
			}
			if strings.Contains(string(res.Body), "password") || strings.Contains(string(res.Body), "authVersion") {
				t.Errorf("me response leaked private user fields: %s", res.Body)
			}
		})
	}
}

type servedOperation struct {
	OperationID string                `json:"operationId"`
	Tags        []string              `json:"tags"`
	Security    []map[string][]string `json:"security"`
}

type servedOpenAPI struct {
	Paths map[string]map[string]servedOperation `json:"paths"`
}

func loadServedOpenAPI(t *testing.T, serverURL string) servedOpenAPI {
	t.Helper()
	res := doAuthRequest(t, http.MethodGet, serverURL+"/openapi.json", "", "")
	if res.Status != http.StatusOK {
		t.Fatalf("GET /openapi.json status = %d: %s", res.Status, res.Body)
	}
	var doc servedOpenAPI
	if err := json.Unmarshal(res.Body, &doc); err != nil {
		t.Fatalf("decode served openapi: %v", err)
	}
	return doc
}

func declaredBearerScopes(doc servedOpenAPI) []string {
	seen := make(map[string]bool)
	for _, methods := range doc.Paths {
		for _, op := range methods {
			for _, alternative := range op.Security {
				for _, scope := range alternative[SchemeName] {
					if scope != "" {
						seen[scope] = true
					}
				}
			}
		}
	}
	out := make([]string, 0, len(seen))
	for scope := range seen {
		out = append(out, scope)
	}
	sort.Strings(out)
	return out
}

func bearerScopes(op servedOperation) ([]string, bool) {
	for _, alternative := range op.Security {
		if scopes, ok := alternative[SchemeName]; ok {
			return scopes, true
		}
	}
	return nil, false
}

func assertPermissionsBody(t *testing.T, res authHTTPResult, wantRole string, wantCaps, declared []string) {
	t.Helper()
	var body PermissionsResponse
	if err := json.Unmarshal(res.Body, &body); err != nil {
		t.Fatalf("decode permissions response: %v", err)
	}
	if got := body.Role; got != wantRole {
		t.Errorf("permissions role = %q, want %q", got, wantRole)
	}
	if got := body.Capabilities; !slices.Equal(got, wantCaps) {
		t.Errorf("permissions capabilities = %v, want %v", got, wantCaps)
	}
	if got := body.Available; !slices.Equal(got, declared) {
		t.Errorf("permissions available = %v, want served OpenAPI scopes %v", got, declared)
	}
}

func TestAuthPermissionsEndpoint(t *testing.T) {
	fx := openAuthFixture(t)
	doc := loadServedOpenAPI(t, fx.server.URL)
	declared := declaredBearerScopes(doc)
	wantDeclared := []string{
		"correlations:read", "search:read", "series:read",
		"users:read", "writer:write",
	}
	if !slices.Equal(declared, wantDeclared) {
		t.Fatalf("declared bearer scopes = %v, want %v", declared, wantDeclared)
	}
	adminCaps := []string{
		"correlations:read", "search:read", "series:read",
		"users:read", "writer:write",
	}
	cases := []struct {
		name          string
		token         string
		wantStatus    int
		wantChallenge bool
		wantRole      string
		wantCaps      []string
	}{
		{"admin caller", fx.adminToken, http.StatusOK, false, "admin", adminCaps},
		{"viewer caller", fx.viewerToken, http.StatusOK, false, "viewer", []string{"series:read"}},
		{"writer caller", fx.writerToken, http.StatusOK, false, "writer", []string{"writer:write"}},
		{"no token", "", http.StatusUnauthorized, true, "", nil},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			res := doAuthRequest(t, http.MethodGet, fx.server.URL+"/api/auth/permissions", tc.token, "")
			if got := res.Status; got != tc.wantStatus {
				t.Fatalf("GET /api/auth/permissions status = %d, want %d: %s", got, tc.wantStatus, res.Body)
			}
			if tc.wantStatus != http.StatusOK {
				assertChallenge(t, res, tc.wantChallenge)
				return
			}
			assertPermissionsBody(t, res, tc.wantRole, tc.wantCaps, declared)
		})
	}
}

func TestServedOpenAPIAdvertisesAuthSecurity(t *testing.T) {
	fx := openAuthFixture(t)
	doc := loadServedOpenAPI(t, fx.server.URL)
	cases := []struct {
		name       string
		method     string
		path       string
		wantPublic bool
		wantScopes []string
	}{
		{"login is public", http.MethodPost, "/api/auth/login", true, nil},
		{"me requires a bearer token only", http.MethodGet, "/api/auth/me", false, []string{}},
		{"permissions requires a bearer token only", http.MethodGet, "/api/auth/permissions", false, []string{}},
		{"renounce requires a bearer token only", http.MethodPost, "/api/auth/renounce", false, []string{}},
		{"series keeps its read scope", http.MethodGet, "/api/series", false, []string{"series:read"}},
		{"roles list requires users read", http.MethodGet, "/api/roles", false, []string{"users:read"}},
		{"role upsert is tree authorized with bearer only", http.MethodPut, "/api/roles/{name}", false, []string{}},
		{"role delete is tree authorized with bearer only", http.MethodDelete, "/api/roles/{name}", false, []string{}},
		{"users list requires users read", http.MethodGet, "/api/users", false, []string{"users:read"}},
		{"user create is tree authorized with bearer only", http.MethodPost, "/api/users", false, []string{}},
		{"user get requires users read", http.MethodGet, "/api/users/{id}", false, []string{"users:read"}},
		{"user update is tree authorized with bearer only", http.MethodPatch, "/api/users/{id}", false, []string{}},
		{"user delete is tree authorized with bearer only", http.MethodDelete, "/api/users/{id}", false, []string{}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			op, ok := doc.Paths[tc.path][strings.ToLower(tc.method)]
			if !ok {
				t.Fatalf("operation %s %s missing from served OpenAPI", tc.method, tc.path)
			}
			if tc.wantPublic {
				if got := len(op.Security); got != 0 {
					t.Errorf("%s %s security entries = %d, want 0 (public)", tc.method, tc.path, got)
				}
				return
			}
			scopes, ok := bearerScopes(op)
			if !ok {
				t.Fatalf("%s %s has no bearer security requirement", tc.method, tc.path)
			}
			if !slices.Equal(scopes, tc.wantScopes) {
				t.Errorf("%s %s bearer scopes = %v, want %v", tc.method, tc.path, scopes, tc.wantScopes)
			}
		})
	}
}

func TestAuthMiddlewareEnforcesScopes(t *testing.T) {
	fx := openAuthFixture(t)
	store := fx.env.store
	ctx := t.Context()

	staleUser := mustCreateUser(t, store, CreateUserParams{
		Email: "stale@example.test", PasswordHash: mustHashPassword(t, authTestPassword), Role: "viewer",
	})
	staleToken := fx.loginToken(t, staleUser.Email, authTestPassword)
	if _, err := store.UpdateUserPassword(ctx, staleUser.ID, mustHashPassword(t, "rotated-password"), "test"); err != nil {
		t.Fatalf("rotate password: %v", err)
	}

	disabled := mustCreateUser(t, store, CreateUserParams{
		Email: "disabled@example.test", PasswordHash: mustHashPassword(t, authTestPassword), Role: "viewer",
	})
	disabled, err := store.UpdateUserStatus(ctx, disabled.ID, StatusDisabled, "test")
	if err != nil {
		t.Fatalf("disable user: %v", err)
	}
	disabledToken, err := fx.auth.signer.Mint(disabled.ID, disabled.Email, true, int64(disabled.AuthVersion))
	if err != nil {
		t.Fatalf("mint disabled user token: %v", err)
	}

	deleted := mustCreateUser(t, store, CreateUserParams{
		Email: "deleted@example.test", PasswordHash: mustHashPassword(t, authTestPassword), Role: "viewer",
	})
	deletedToken, err := fx.auth.signer.Mint(deleted.ID, deleted.Email, true, int64(deleted.AuthVersion))
	if err != nil {
		t.Fatalf("mint deleted user token: %v", err)
	}
	if err := store.DeleteUser(ctx, deleted.ID, "test"); err != nil {
		t.Fatalf("delete user: %v", err)
	}

	cases := []struct {
		name          string
		method        string
		path          string
		token         string
		body          string
		wantStatus    int
		wantChallenge bool
	}{
		{"public health needs no token", http.MethodGet, "/api/health", "", "", http.StatusOK, false},
		{"missing token is unauthorized", http.MethodGet, "/api/series", "", "", http.StatusUnauthorized, true},
		{"invalid token is unauthorized", http.MethodGet, "/api/series", "not-a-jwt", "", http.StatusUnauthorized, true},
		{"deleted subject is unauthorized", http.MethodGet, "/api/series", deletedToken, "", http.StatusUnauthorized, true},
		{"admin token reads series", http.MethodGet, "/api/series", fx.adminToken, "", http.StatusOK, false},
		{"viewer token with series read", http.MethodGet, "/api/series", fx.viewerToken, "", http.StatusOK, false},
		{"writer token missing series read", http.MethodGet, "/api/series", fx.writerToken, "", http.StatusForbidden, false},
		{"writer token missing search read", http.MethodGet, "/api/search?q=test", fx.writerToken, "", http.StatusForbidden, false},
		{"viewer token missing writer write", http.MethodPost, "/api/write", fx.viewerToken, `{"premise":"test"}`, http.StatusForbidden, false},
		{"stale auth version is forbidden", http.MethodGet, "/api/series", staleToken, "", http.StatusForbidden, false},
		{"stale auth version on me is forbidden", http.MethodGet, "/api/auth/me", staleToken, "", http.StatusForbidden, false},
		{"disabled user with current token is forbidden", http.MethodGet, "/api/series", disabledToken, "", http.StatusForbidden, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			res := doAuthRequest(t, tc.method, fx.server.URL+tc.path, tc.token, tc.body)
			if got := res.Status; got != tc.wantStatus {
				t.Fatalf("%s %s status = %d, want %d: %s", tc.method, tc.path, got, tc.wantStatus, res.Body)
			}
			assertChallenge(t, res, tc.wantChallenge)
		})
	}
}
