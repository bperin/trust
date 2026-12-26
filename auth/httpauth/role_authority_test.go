package httpauth

import (
	"context"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"

	"github.com/danielgtaylor/huma/v2"
	"github.com/danielgtaylor/huma/v2/adapters/humago"
)

type fakeRoleAuthority struct {
	mu      sync.RWMutex
	allowed bool
}

func (f *fakeRoleAuthority) AllowsRoles([]string, ...string) bool {
	f.mu.RLock()
	defer f.mu.RUnlock()
	return f.allowed
}

func (f *fakeRoleAuthority) Capabilities(string) []string {
	f.mu.RLock()
	defer f.mu.RUnlock()
	return []string{"series:read"}
}

func (f *fakeRoleAuthority) CanManage(string, string) bool {
	f.mu.RLock()
	defer f.mu.RUnlock()
	return f.allowed
}

func (f *fakeRoleAuthority) setAllowed(value bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.allowed = value
}

var _ RoleAuthority = (*fakeRoleAuthority)(nil)

type authorityResponse struct {
	Body struct {
		OK bool `json:"ok"`
	}
}

// TestHumaMiddlewareReadsLiveRoleAuthority flips a fake authority between
// requests and expects the same token to follow it each time.
func TestHumaMiddlewareReadsLiveRoleAuthority(t *testing.T) {
	t.Parallel()
	roles := &fakeRoleAuthority{}
	signer, err := NewDevSigner([]byte("authority-secret"), DevOptions{Issuer: "trust-test", Audience: []string{"api"}})
	if err != nil {
		t.Fatal(err)
	}
	token, err := signer.Mint("sub-viewer", "viewer@example.com", true, 1)
	if err != nil {
		t.Fatal(err)
	}
	resolver := ResolverFunc[humaActor](func(context.Context, Identity) (humaActor, error) {
		return humaActor{ID: "u1", Roles: []string{"viewer"}}, nil
	})
	mux := http.NewServeMux()
	cfg := huma.DefaultConfig("Trust Authority Test", "1.0.0")
	cfg.Components.SecuritySchemes = map[string]*huma.SecurityScheme{
		"bearer": {Type: "http", Scheme: "bearer", BearerFormat: "JWT"},
	}
	api := humago.New(mux, cfg)
	api.UseMiddleware(NewHumaMiddleware(api, "bearer", signer, resolver, func(a humaActor) []string { return a.Roles }, roles))
	huma.Register(api, huma.Operation{
		OperationID: "series", Method: http.MethodGet, Path: "/api/series",
		Security: []map[string][]string{{"bearer": {"series:read"}}},
	}, func(context.Context, *struct{}) (*authorityResponse, error) {
		return &authorityResponse{}, nil
	})

	if got := authorityRequestStatus(mux, token); got != http.StatusForbidden {
		t.Fatalf("GET /api/series before flip status = %d, want 403", got)
	}
	roles.setAllowed(true)
	if got := authorityRequestStatus(mux, token); got != http.StatusOK {
		t.Fatalf("GET /api/series after flip status = %d, want 200", got)
	}
	roles.setAllowed(false)
	if got := authorityRequestStatus(mux, token); got != http.StatusForbidden {
		t.Fatalf("GET /api/series after second flip status = %d, want 403", got)
	}
}

func authorityRequestStatus(mux *http.ServeMux, token string) int {
	req := httptest.NewRequest(http.MethodGet, "/api/series", nil)
	req.Header.Set("Authorization", "Bearer "+token)
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, req)
	return rec.Code
}

// TestRequireCapabilitiesUsesRoleAuthority checks the plain net/http wrapper
// consults a non-RoleSet RoleAuthority.
func TestRequireCapabilitiesUsesRoleAuthority(t *testing.T) {
	t.Parallel()
	roles := &fakeRoleAuthority{allowed: true}
	handler := RequireCapabilities(func(a humaActor) []string { return a.Roles }, roles,
		[]string{"series:read"})(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	}))
	ctx := WithActor(t.Context(), Identity{}, humaActor{ID: "u1", Roles: []string{"viewer"}})
	if got := authorityHandlerStatus(handler, ctx); got != http.StatusNoContent {
		t.Fatalf("RequireCapabilities allowed status = %d, want 204", got)
	}
	roles.setAllowed(false)
	if got := authorityHandlerStatus(handler, ctx); got != http.StatusForbidden {
		t.Fatalf("RequireCapabilities denied status = %d, want 403", got)
	}
}

func authorityHandlerStatus(handler http.Handler, ctx context.Context) int {
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, httptest.NewRequestWithContext(ctx, http.MethodGet, "/api/series", nil))
	return rec.Code
}
