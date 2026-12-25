package httpauth

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"slices"
	"testing"

	"github.com/danielgtaylor/huma/v2"
	"github.com/danielgtaylor/huma/v2/adapters/humago"
)

type humaActor struct {
	ID    string
	Roles []string
}

func TestRoleSetHierarchyAndErrors(t *testing.T) {
	t.Parallel()

	roles, err := NewRoleSet([]Role{
		{Name: "viewer", Capabilities: []string{"series:read", "correlations:read"}},
		{Name: "curator", Parents: []string{"viewer"}, Capabilities: []string{"writer:write", "search:read"}},
		{Name: "admin", Parents: []string{"curator"}, Capabilities: []string{"users:read", "users:write", "series:*"}},
	})
	if err != nil {
		t.Fatalf("NewRoleSet: %v", err)
	}

	got := roles.Capabilities("curator")
	want := []string{"correlations:read", "search:read", "series:read", "writer:write"}
	if !slices.Equal(got, want) {
		t.Fatalf("curator capabilities = %v, want %v", got, want)
	}

	if !roles.Allows([]string{"curator"}, "series:read", "writer:write") {
		t.Fatal("curator should inherit series:read and hold writer:write")
	}
	if roles.Allows([]string{"curator"}, "users:write") {
		t.Fatal("curator must not hold users:write")
	}
	if !roles.Allows([]string{"admin"}, "series:write", "users:write", "correlations:read") {
		t.Fatal("admin should inherit wildcard series:* and parent capabilities")
	}

	for _, tc := range []struct {
		name  string
		input []Role
		want  error
	}{
		{name: "empty name", input: []Role{{Name: " "}}, want: ErrEmptyRoleName},
		{name: "duplicate", input: []Role{{Name: "a"}, {Name: "a"}}, want: ErrDuplicateRole},
		{name: "unknown parent", input: []Role{{Name: "a", Parents: []string{"missing"}}}, want: ErrUnknownRoleParent},
		{name: "cycle", input: []Role{{Name: "a", Parents: []string{"b"}}, {Name: "b", Parents: []string{"a"}}}, want: ErrRoleCycle},
	} {
		if _, err := NewRoleSet(tc.input); !errors.Is(err, tc.want) {
			t.Fatalf("%s: got err=%v, want %v", tc.name, err, tc.want)
		}
	}
}

func TestHumaMiddlewareCapabilityGates(t *testing.T) {
	t.Parallel()

	roles, err := NewRoleSet([]Role{
		{Name: "viewer", Capabilities: []string{"series:read"}},
		{Name: "curator", Parents: []string{"viewer"}, Capabilities: []string{"writer:write"}},
		{Name: "admin", Parents: []string{"curator"}, Capabilities: []string{"*"}},
	})
	if err != nil {
		t.Fatal(err)
	}
	signer, err := NewDevSigner([]byte("huma-secret"), DevOptions{Issuer: "trust-test", Audience: []string{"api"}})
	if err != nil {
		t.Fatal(err)
	}
	viewerTok, _ := signer.Mint("sub-viewer", "v@example.com", true, 1)
	curatorTok, _ := signer.Mint("sub-curator", "c@example.com", true, 1)
	adminTok, _ := signer.Mint("sub-admin", "a@example.com", true, 1)

	resolver := ResolverFunc[humaActor](func(_ context.Context, id Identity) (humaActor, error) {
		switch id.Subject {
		case "sub-viewer":
			return humaActor{ID: "u1", Roles: []string{"viewer"}}, nil
		case "sub-curator":
			return humaActor{ID: "u2", Roles: []string{"curator"}}, nil
		case "sub-admin":
			return humaActor{ID: "u3", Roles: []string{"admin"}}, nil
		default:
			return humaActor{}, ErrUnauthenticated
		}
	})

	mux := http.NewServeMux()
	cfg := huma.DefaultConfig("Trust Test", "1.0.0")
	cfg.Components.SecuritySchemes = map[string]*huma.SecurityScheme{
		"bearer": {Type: "http", Scheme: "bearer", BearerFormat: "JWT"},
	}
	api := humago.New(mux, cfg)
	api.UseMiddleware(NewHumaMiddleware(
		api,
		"bearer",
		signer,
		resolver,
		func(a humaActor) []string { return a.Roles },
		roles,
	))

	type msgOut struct {
		Body struct {
			Actor string `json:"actor"`
		}
	}
	huma.Register(api, huma.Operation{
		OperationID: "health", Method: http.MethodGet, Path: "/api/health",
	}, func(_ context.Context, _ *struct{}) (*msgOut, error) {
		out := &msgOut{}
		out.Body.Actor = "public"
		return out, nil
	})
	huma.Register(api, huma.Operation{
		OperationID: "list-series", Method: http.MethodGet, Path: "/api/series",
		Security: []map[string][]string{{"bearer": {"series:read"}}},
	}, func(ctx context.Context, _ *struct{}) (*msgOut, error) {
		actor, _ := ActorFromContext[humaActor](ctx)
		out := &msgOut{}
		out.Body.Actor = actor.ID
		return out, nil
	})
	huma.Register(api, huma.Operation{
		OperationID: "write-draft", Method: http.MethodPost, Path: "/api/write",
		Security: []map[string][]string{{"bearer": {"writer:write"}}},
	}, func(ctx context.Context, _ *struct{}) (*msgOut, error) {
		actor, _ := ActorFromContext[humaActor](ctx)
		out := &msgOut{}
		out.Body.Actor = actor.ID
		return out, nil
	})
	huma.Register(api, huma.Operation{
		OperationID: "manage-users", Method: http.MethodPost, Path: "/api/users",
		Security: []map[string][]string{{"bearer": {"users:write"}}},
	}, func(ctx context.Context, _ *struct{}) (*msgOut, error) {
		actor, _ := ActorFromContext[humaActor](ctx)
		out := &msgOut{}
		out.Body.Actor = actor.ID
		return out, nil
	})

	caps := CollectCapabilities(api.OpenAPI(), "bearer")
	if !slices.Equal(caps, []string{"series:read", "users:write", "writer:write"}) {
		t.Fatalf("collected capabilities = %v", caps)
	}

	call := func(method, path, tok string) int {
		req := httptest.NewRequest(method, path, nil)
		if tok != "" {
			req.Header.Set("Authorization", "Bearer "+tok)
		}
		rec := httptest.NewRecorder()
		mux.ServeHTTP(rec, req)
		return rec.Code
	}

	if code := call(http.MethodGet, "/api/health", ""); code != http.StatusOK {
		t.Fatalf("public health = %d, want 200", code)
	}
	if code := call(http.MethodGet, "/api/series", ""); code != http.StatusUnauthorized {
		t.Fatalf("anon series = %d, want 401", code)
	}
	if code := call(http.MethodGet, "/api/series", viewerTok); code != http.StatusOK {
		t.Fatalf("viewer series = %d, want 200", code)
	}
	if code := call(http.MethodPost, "/api/write", viewerTok); code != http.StatusForbidden {
		t.Fatalf("viewer write = %d, want 403", code)
	}
	if code := call(http.MethodPost, "/api/write", curatorTok); code != http.StatusOK {
		t.Fatalf("curator write = %d, want 200", code)
	}
	if code := call(http.MethodGet, "/api/series", curatorTok); code != http.StatusOK {
		t.Fatalf("curator inherited series = %d, want 200", code)
	}
	if code := call(http.MethodPost, "/api/users", curatorTok); code != http.StatusForbidden {
		t.Fatalf("curator users = %d, want 403", code)
	}
	if code := call(http.MethodPost, "/api/users", adminTok); code != http.StatusOK {
		t.Fatalf("admin users = %d, want 200", code)
	}
}
