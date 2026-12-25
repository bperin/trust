package httpauth

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"reflect"
	"slices"
	"testing"

	"github.com/danielgtaylor/huma/v2"
	"github.com/danielgtaylor/huma/v2/adapters/humago"
)

type humaActor struct {
	ID    string
	Roles []string
}

func roleSetForTest(t *testing.T, roles []Role) *RoleSet {
	t.Helper()
	rs, err := NewRoleSet(roles)
	if err != nil {
		t.Fatalf("NewRoleSet: %v", err)
	}
	return rs
}

func TestRoleSetRootOnly(t *testing.T) {
	t.Parallel()

	roles := roleSetForTest(t, []Role{
		{Name: "owner", Capabilities: []string{"vault:open", "*", "vault:open"}},
	})
	tests := []struct {
		name string
		got  any
		want any
	}{
		{name: "root", got: roles.Root(), want: "owner"},
		{name: "root admin", got: roles.Admin("owner"), want: ""},
		{name: "root is its own ancestor", got: roles.IsAncestor("owner", "owner"), want: true},
		{name: "root capabilities sorted deduped", got: roles.Capabilities("owner"), want: []string{"*", "vault:open"}},
		{name: "root wildcard allows", got: roles.Allows("owner", "users:write"), want: true},
		{name: "root exact allows", got: roles.Allows("owner", "vault:open"), want: true},
		{name: "unknown role denied", got: roles.Allows("ghost", "vault:open"), want: false},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			if got, want := tc.got, tc.want; !reflect.DeepEqual(got, want) {
				t.Fatalf("root-only set: got %v, want %v", got, want)
			}
		})
	}
}

func TestRoleSetAdminTree(t *testing.T) {
	t.Parallel()

	roles := roleSetForTest(t, []Role{
		{Name: "admin"},
		{Name: "curator", Admin: "admin", Capabilities: []string{"writer:write", "search:read"}},
		{Name: "viewer", Admin: "curator", Capabilities: []string{"series:read", "correlations:read"}},
		{Name: "auditor", Admin: "admin", Capabilities: []string{"audit:read"}},
	})

	if got, want := roles.Root(), "admin"; got != want {
		t.Fatalf("RoleSet.Root(): got %q, want %q", got, want)
	}

	adminTests := []struct {
		name     string
		roleName string
		want     string
	}{
		{name: "root role has no admin", roleName: "admin", want: ""},
		{name: "child admin", roleName: "curator", want: "admin"},
		{name: "grandchild admin", roleName: "viewer", want: "curator"},
		{name: "sibling admin", roleName: "auditor", want: "admin"},
		{name: "unknown role has no admin", roleName: "ghost", want: ""},
	}
	for _, tc := range adminTests {
		t.Run("Admin/"+tc.name, func(t *testing.T) {
			t.Parallel()
			if got := roles.Admin(tc.roleName); got != tc.want {
				t.Fatalf("RoleSet.Admin(%q): got %q, want %q", tc.roleName, got, tc.want)
			}
		})
	}

	ancestorTests := []struct {
		name     string
		ancestor string
		role     string
		want     bool
	}{
		{name: "root is ancestor of grandchild", ancestor: "admin", role: "viewer", want: true},
		{name: "direct admin is ancestor", ancestor: "curator", role: "viewer", want: true},
		{name: "role is its own ancestor", ancestor: "viewer", role: "viewer", want: true},
		{name: "root is its own ancestor", ancestor: "admin", role: "admin", want: true},
		{name: "child is not ancestor of admin", ancestor: "viewer", role: "curator", want: false},
		{name: "sibling is not ancestor", ancestor: "auditor", role: "viewer", want: false},
		{name: "unknown ancestor", ancestor: "ghost", role: "viewer", want: false},
		{name: "unknown role", ancestor: "admin", role: "ghost", want: false},
		{name: "empty ancestor", ancestor: "", role: "admin", want: false},
	}
	for _, tc := range ancestorTests {
		t.Run("IsAncestor/"+tc.name, func(t *testing.T) {
			t.Parallel()
			if got := roles.IsAncestor(tc.ancestor, tc.role); got != tc.want {
				t.Fatalf("RoleSet.IsAncestor(%q, %q): got %v, want %v", tc.ancestor, tc.role, got, tc.want)
			}
		})
	}
}

func TestRoleSetCapabilities(t *testing.T) {
	t.Parallel()

	roles := roleSetForTest(t, []Role{
		{Name: "admin", Capabilities: []string{"users:read", "users:write"}},
		{Name: "curator", Admin: "admin", Capabilities: []string{"writer:write", "search:read"}},
		{Name: "viewer", Admin: "curator", Capabilities: []string{"zeta:read", "series:read", "zeta:read", " series:read "}},
		{Name: "wild", Admin: "admin", Capabilities: []string{"series:*"}},
		{Name: "empty", Admin: "admin"},
	})

	tests := []struct {
		name     string
		roleName string
		want     []string
	}{
		{name: "root owns only its capabilities", roleName: "admin", want: []string{"users:read", "users:write"}},
		{name: "child owns only its capabilities", roleName: "curator", want: []string{"search:read", "writer:write"}},
		{name: "grandchild owns only sorted deduped capabilities", roleName: "viewer", want: []string{"series:read", "zeta:read"}},
		{name: "wildcard stays unexpanded", roleName: "wild", want: []string{"series:*"}},
		{name: "role with no capabilities", roleName: "empty", want: []string{}},
		{name: "unknown role", roleName: "ghost", want: []string(nil)},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			got := roles.Capabilities(tc.roleName)
			if !reflect.DeepEqual(got, tc.want) {
				t.Fatalf("RoleSet.Capabilities(%q): got %v, want %v", tc.roleName, got, tc.want)
			}
		})
	}
}

func TestRoleSetAllows(t *testing.T) {
	t.Parallel()

	roles := roleSetForTest(t, []Role{
		{Name: "admin", Capabilities: []string{"users:read", "users:write"}},
		{Name: "curator", Admin: "admin", Capabilities: []string{"writer:write", "search:read"}},
		{Name: "viewer", Admin: "curator", Capabilities: []string{"series:read", "correlations:read"}},
		{Name: "series-wild", Admin: "admin", Capabilities: []string{"series:*"}},
		{Name: "all-wild", Admin: "admin", Capabilities: []string{"*"}},
		{Name: "empty", Admin: "admin"},
	})

	tests := []struct {
		name     string
		roleName string
		required []string
		want     bool
	}{
		{name: "own exact capability", roleName: "viewer", required: []string{"series:read"}, want: true},
		{name: "own exact capabilities", roleName: "viewer", required: []string{"series:read", "correlations:read"}, want: true},
		{name: "no inherited admin capability", roleName: "viewer", required: []string{"writer:write"}, want: false},
		{name: "no inherited child capability", roleName: "curator", required: []string{"series:read"}, want: false},
		{name: "root does not inherit descendant capability", roleName: "admin", required: []string{"series:read"}, want: false},
		{name: "namespace wildcard matches", roleName: "series-wild", required: []string{"series:write"}, want: true},
		{name: "namespace wildcard misses other namespace", roleName: "series-wild", required: []string{"writer:write"}, want: false},
		{name: "full wildcard matches any namespace", roleName: "all-wild", required: []string{"users:write", "vault:open"}, want: true},
		{name: "no required capabilities", roleName: "empty", required: nil, want: true},
		{name: "unknown role denied", roleName: "ghost", required: []string{"series:read"}, want: false},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			if got := roles.Allows(tc.roleName, tc.required...); got != tc.want {
				t.Fatalf("RoleSet.Allows(%q, %v): got %v, want %v", tc.roleName, tc.required, got, tc.want)
			}
		})
	}
}

func TestRoleSetAllowsRoles(t *testing.T) {
	t.Parallel()

	roles := roleSetForTest(t, []Role{
		{Name: "admin", Capabilities: []string{"users:read", "users:write"}},
		{Name: "curator", Admin: "admin", Capabilities: []string{"writer:write"}},
		{Name: "viewer", Admin: "curator", Capabilities: []string{"series:read"}},
		{Name: "series-wild", Admin: "admin", Capabilities: []string{"series:*"}},
		{Name: "all-wild", Admin: "admin", Capabilities: []string{"*"}},
	})

	tests := []struct {
		name      string
		roleNames []string
		required  []string
		want      bool
	}{
		{name: "union spans distinct roles", roleNames: []string{"viewer", "curator"}, required: []string{"series:read", "writer:write"}, want: true},
		{name: "union does not inherit", roleNames: []string{"curator"}, required: []string{"series:read"}, want: false},
		{name: "union with namespace wildcard role", roleNames: []string{"viewer", "series-wild"}, required: []string{"series:read", "series:write"}, want: true},
		{name: "union with full wildcard role", roleNames: []string{"viewer", "all-wild"}, required: []string{"users:write", "vault:open"}, want: true},
		{name: "union still rejects unheld capability", roleNames: []string{"viewer", "curator"}, required: []string{"users:write"}, want: false},
		{name: "no roles", roleNames: nil, required: []string{"series:read"}, want: false},
		{name: "no required capabilities", roleNames: nil, required: nil, want: true},
		{name: "unknown roles ignored", roleNames: []string{"ghost", "viewer"}, required: []string{"series:read"}, want: true},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			if got := roles.AllowsRoles(tc.roleNames, tc.required...); got != tc.want {
				t.Fatalf("RoleSet.AllowsRoles(%v, %v): got %v, want %v", tc.roleNames, tc.required, got, tc.want)
			}
		})
	}
}

func TestNewRoleSetErrors(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name  string
		input []Role
		want  error
	}{
		{name: "empty name", input: []Role{{Name: "root"}, {Name: " "}}, want: ErrEmptyRoleName},
		{name: "duplicate role", input: []Role{{Name: "root"}, {Name: "root"}}, want: ErrDuplicateRole},
		{name: "unknown admin", input: []Role{{Name: "root"}, {Name: "child", Admin: "missing"}}, want: ErrUnknownRoleAdmin},
		{name: "self cycle", input: []Role{{Name: "root"}, {Name: "loop", Admin: "loop"}}, want: ErrRoleCycle},
		{name: "three role cycle", input: []Role{{Name: "root"}, {Name: "a", Admin: "c"}, {Name: "b", Admin: "a"}, {Name: "c", Admin: "b"}}, want: ErrRoleCycle},
		{name: "rootless cycle", input: []Role{{Name: "a", Admin: "b"}, {Name: "b", Admin: "a"}}, want: ErrRoleCycle},
		{name: "no roles", input: nil, want: ErrNoRoot},
		{name: "empty roles", input: []Role{}, want: ErrNoRoot},
		{name: "multiple roots", input: []Role{{Name: "a"}, {Name: "b"}}, want: ErrMultipleRoots},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			got, err := NewRoleSet(tc.input)
			if got != nil {
				t.Fatalf("NewRoleSet(%s): got %+v, want nil", tc.name, got)
			}
			if !errors.Is(err, tc.want) {
				t.Fatalf("NewRoleSet(%s): got err=%v, want %v", tc.name, err, tc.want)
			}
		})
	}
}

func TestRoleSetHas(t *testing.T) {
	t.Parallel()

	roles := roleSetForTest(t, []Role{
		{Name: "root", Capabilities: []string{"series:read"}},
		{Name: "child", Admin: "root"},
	})
	tests := []struct {
		name     string
		roleName string
		want     bool
	}{
		{name: "root role", roleName: "root", want: true},
		{name: "child role", roleName: "child", want: true},
		{name: "unknown role", roleName: "ghost", want: false},
		{name: "empty role name", roleName: "", want: false},
		{name: "untrimmed role name", roleName: " root ", want: false},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			if got := roles.Has(tc.roleName); got != tc.want {
				t.Fatalf("RoleSet.Has(%q): got %v, want %v", tc.roleName, got, tc.want)
			}
		})
	}
}

func TestRoleSetNilReceiver(t *testing.T) {
	t.Parallel()

	var roles *RoleSet
	tests := []struct {
		name string
		got  any
		want any
	}{
		{name: "Capabilities", got: roles.Capabilities("viewer"), want: []string(nil)},
		{name: "Allows", got: roles.Allows("viewer", "series:read"), want: false},
		{name: "AllowsRoles", got: roles.AllowsRoles([]string{"viewer"}, "series:read"), want: false},
		{name: "Allows without requirements", got: roles.Allows("viewer"), want: true},
		{name: "Has", got: roles.Has("viewer"), want: false},
		{name: "Admin", got: roles.Admin("viewer"), want: ""},
		{name: "Root", got: roles.Root(), want: ""},
		{name: "IsAncestor", got: roles.IsAncestor("viewer", "viewer"), want: false},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			if got, want := tc.got, tc.want; !reflect.DeepEqual(got, want) {
				t.Fatalf("nil RoleSet %s: got %v, want %v", tc.name, got, want)
			}
		})
	}
}

func TestHumaMiddlewareCapabilityGates(t *testing.T) {
	t.Parallel()

	roles := roleSetForTest(t, []Role{
		{Name: "admin", Capabilities: []string{"*"}},
		{Name: "curator", Admin: "admin", Capabilities: []string{"writer:write"}},
		{Name: "viewer", Admin: "curator", Capabilities: []string{"series:read"}},
	})
	signer, err := NewDevSigner([]byte("huma-secret"), DevOptions{Issuer: "trust-test", Audience: []string{"api"}})
	if err != nil {
		t.Fatal(err)
	}
	mint := func(subject, email string) string {
		t.Helper()
		tok, err := signer.Mint(subject, email, true, 1)
		if err != nil {
			t.Fatalf("Mint(%s): %v", subject, err)
		}
		return tok
	}
	viewerTok := mint("sub-viewer", "v@example.com")
	curatorTok := mint("sub-curator", "c@example.com")
	adminTok := mint("sub-admin", "a@example.com")
	bothTok := mint("sub-both", "b@example.com")

	resolver := ResolverFunc[humaActor](func(_ context.Context, id Identity) (humaActor, error) {
		switch id.Subject {
		case "sub-viewer":
			return humaActor{ID: "u1", Roles: []string{"viewer"}}, nil
		case "sub-curator":
			return humaActor{ID: "u2", Roles: []string{"curator"}}, nil
		case "sub-admin":
			return humaActor{ID: "u3", Roles: []string{"admin"}}, nil
		case "sub-both":
			return humaActor{ID: "u4", Roles: []string{"viewer", "curator"}}, nil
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
	if want := []string{"series:read", "users:write", "writer:write"}; !slices.Equal(caps, want) {
		t.Fatalf("CollectedCapabilities(): got %v, want %v", caps, want)
	}

	calls := []struct {
		name   string
		method string
		path   string
		token  string
		want   int
	}{
		{name: "public health", method: http.MethodGet, path: "/api/health", want: http.StatusOK},
		{name: "anonymous series", method: http.MethodGet, path: "/api/series", want: http.StatusUnauthorized},
		{name: "viewer owns series read", method: http.MethodGet, path: "/api/series", token: viewerTok, want: http.StatusOK},
		{name: "viewer lacks write", method: http.MethodPost, path: "/api/write", token: viewerTok, want: http.StatusForbidden},
		{name: "curator owns write", method: http.MethodPost, path: "/api/write", token: curatorTok, want: http.StatusOK},
		{name: "curator does not inherit viewer read", method: http.MethodGet, path: "/api/series", token: curatorTok, want: http.StatusForbidden},
		{name: "curator lacks users write", method: http.MethodPost, path: "/api/users", token: curatorTok, want: http.StatusForbidden},
		{name: "admin wildcard allows users write", method: http.MethodPost, path: "/api/users", token: adminTok, want: http.StatusOK},
		{name: "admin wildcard allows series read", method: http.MethodGet, path: "/api/series", token: adminTok, want: http.StatusOK},
		{name: "viewer plus curator union reads series", method: http.MethodGet, path: "/api/series", token: bothTok, want: http.StatusOK},
		{name: "viewer plus curator union writes", method: http.MethodPost, path: "/api/write", token: bothTok, want: http.StatusOK},
		{name: "viewer plus curator union lacks users write", method: http.MethodPost, path: "/api/users", token: bothTok, want: http.StatusForbidden},
	}
	for _, tc := range calls {
		t.Run(tc.name, func(t *testing.T) {
			req := httptest.NewRequest(tc.method, tc.path, nil)
			if tc.token != "" {
				req.Header.Set("Authorization", "Bearer "+tc.token)
			}
			rec := httptest.NewRecorder()
			mux.ServeHTTP(rec, req)
			if got := rec.Code; got != tc.want {
				t.Fatalf("%s: got %d, want %d", tc.name, got, tc.want)
			}
		})
	}
}
