package users

import (
	"io"
	"net/http"
	"strings"
	"testing"
)

func attackDoRawRequest(t *testing.T, method, url string, headers http.Header, body string) authHTTPResult {
	t.Helper()
	var reader io.Reader
	if body != "" {
		reader = strings.NewReader(body)
	}
	req, err := http.NewRequestWithContext(t.Context(), method, url, reader)
	if err != nil {
		t.Fatalf("build %s %s: %v", method, url, err)
	}
	for name, values := range headers {
		for _, value := range values {
			req.Header.Add(name, value)
		}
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

// TestMalformedAuthorizationHeaderRejected exercises the Bearer header parser:
// alternate schemes, missing/empty credentials, surplus whitespace, tab
// separators, multiple Authorization headers, and comma-joined credentials.
func TestMalformedAuthorizationHeaderRejected(t *testing.T) {
	fx := openAuthFixture(t)
	valid := fx.viewerToken
	cases := []struct {
		name       string
		headers    []string
		wantStatus int
	}{
		{"no header", nil, http.StatusUnauthorized},
		{"Basic credentials", []string{"Basic dXNlcjpwYXNz"}, http.StatusUnauthorized},
		{"Token scheme", []string{"Token " + valid}, http.StatusUnauthorized},
		{"Bearer with no credentials", []string{"Bearer"}, http.StatusUnauthorized},
		{"Bearer with only spaces", []string{"Bearer    "}, http.StatusUnauthorized},
		{"Bearer with tab separator", []string{"Bearer\t" + valid}, http.StatusUnauthorized},
		{"Bearer with trailing garbage", []string{"Bearer " + valid + " extra"}, http.StatusUnauthorized},
		{"comma-joined credentials in one header", []string{"Bearer " + valid + ", Bearer " + valid}, http.StatusUnauthorized},
		{"two valid Authorization headers", []string{"Bearer " + valid, "Bearer " + valid}, http.StatusUnauthorized},
		{"valid header plus Basic header", []string{"Bearer " + valid, "Basic dXNlcjpwYXNz"}, http.StatusUnauthorized},
		{"garbage token", []string{"Bearer not-a-jwt"}, http.StatusUnauthorized},
		{"lowercase bearer scheme is accepted", []string{"bearer " + valid}, http.StatusOK},
		{"uppercase BEARER scheme is accepted", []string{"BEARER " + valid}, http.StatusOK},
		{"surrounding whitespace trimmed", []string{"  Bearer " + valid + "  "}, http.StatusOK},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			headers := http.Header{}
			for _, value := range tc.headers {
				headers.Add("Authorization", value)
			}
			res := attackDoRawRequest(t, http.MethodGet, fx.server.URL+"/api/auth/me", headers, "")
			if got := res.Status; got != tc.wantStatus {
				t.Fatalf("GET /api/auth/me status = %d, want %d: %s", got, tc.wantStatus, res.Body)
			}
			if tc.wantStatus == http.StatusUnauthorized {
				assertChallenge(t, res, true)
				attackAssertNoSecretLeak(t, res, "test-jwt-secret", authTestPassword, fx.viewer.PasswordHash, valid)
				return
			}
			assertChallenge(t, res, false)
			if !strings.Contains(string(res.Body), `"role":"viewer"`) {
				t.Errorf("accepted header did not resolve to the viewer: %s", res.Body)
			}
		})
	}
}
