package users

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"

	huma "github.com/danielgtaylor/huma/v2"
	"github.com/danielgtaylor/huma/v2/adapters/humago"
)

// newAuthTestServer serves the users/roles/auth operations plus a handful of
// scoped operations, replacing the discovery server the package originally
// tested against. Auth must mount before the dummy operations register so Huma
// captures its middleware chain.
func newAuthTestServer(t *testing.T, auth *Auth) *httptest.Server {
	t.Helper()
	mux := http.NewServeMux()
	cfg := huma.DefaultConfig("Trust Auth Test API", "1.0.0")
	cfg.CreateHooks = nil
	cfg.Components.SecuritySchemes = map[string]*huma.SecurityScheme{
		SchemeName: {Type: "http", Scheme: "bearer", BearerFormat: "JWT"},
	}
	api := humago.New(mux, cfg)
	if auth != nil {
		auth.Mount(api)
	}
	registerTestOperations(api)
	var handler http.Handler = mux
	if auth != nil {
		handler = auth.ScrubErrorResponses(handler)
	}
	server := httptest.NewServer(handler)
	t.Cleanup(server.Close)
	return server
}

type testOKResponse struct {
	Status string `json:"status"`
}

type testOKOutput struct {
	Body testOKResponse
}

type testSearchInput struct {
	Q        string `query:"q" doc:"Natural-language timeline query"`
	OpaqueID string `query:"opaqueId" doc:"Optional series filter"`
}

type testWriteRequest struct {
	Premise string `json:"premise" doc:"Short-drama premise"`
}

type testWriteInput struct {
	Body testWriteRequest
}

func testScopedOperation(id, method, path, scope string) huma.Operation {
	return huma.Operation{
		OperationID: id, Method: method, Path: path, Tags: []string{"test"},
		Security: []map[string][]string{{SchemeName: {scope}}},
	}
}

func registerTestOperations(api huma.API) {
	ok := func(context.Context, *struct{}) (*testOKOutput, error) {
		return &testOKOutput{Body: testOKResponse{Status: "ok"}}, nil
	}
	huma.Register(api, huma.Operation{
		OperationID: "getHealth", Method: http.MethodGet, Path: "/api/health",
		Summary: "Check test API liveness", Tags: []string{"test"},
	}, ok)
	huma.Register(api, testScopedOperation("listSeries", http.MethodGet, "/api/series", "series:read"), ok)
	huma.Register(api, testScopedOperation("getCorrelations", http.MethodGet, "/api/correlations", "correlations:read"), ok)
	huma.Register(api, testScopedOperation("searchTimeline", http.MethodGet, "/api/search", "search:read"),
		func(context.Context, *testSearchInput) (*testOKOutput, error) {
			return &testOKOutput{Body: testOKResponse{Status: "ok"}}, nil
		})
	huma.Register(api, testScopedOperation("writeEpisode", http.MethodPost, "/api/write", "writer:write"),
		func(context.Context, *testWriteInput) (*testOKOutput, error) {
			return &testOKOutput{Body: testOKResponse{Status: "ok"}}, nil
		})
}
