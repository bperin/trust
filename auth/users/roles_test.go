package users

import (
	"errors"
	"slices"
	"testing"
)

func TestSeedAdminRole(t *testing.T) {
	env := openTestEnv(t)
	store := env.store
	role, err := store.GetRole(t.Context(), "admin")
	if err != nil {
		t.Fatalf("GetRole(admin): %v", err)
	}
	if role.Admin != "" {
		t.Errorf("seeded admin parent = %q, want %q", role.Admin, "")
	}
	wantCaps := []string{
		"correlations:read", "search:read", "series:read",
		"users:read", "writer:write",
	}
	if got := role.Capabilities; !slices.Equal(got, wantCaps) {
		t.Errorf("seeded admin capabilities = %v, want %v", got, wantCaps)
	}
	if role.CreatedAt.IsZero() || role.UpdatedAt.IsZero() {
		t.Errorf("seeded admin timestamps = (%v, %v), want both non-zero", role.CreatedAt, role.UpdatedAt)
	}
	if _, err := store.GetRole(t.Context(), "ghost"); !errors.Is(err, ErrRoleNotFound) {
		t.Errorf("GetRole(ghost) error = %v, want %v", err, ErrRoleNotFound)
	}
}

func TestNormalizeCapabilities(t *testing.T) {
	cases := []struct {
		name string
		in   []string
		want []string
	}{
		{"nil", nil, []string{}},
		{"trims dedupes and sorts", []string{" writer:write ", "series:read", "writer:write", "", "   "}, []string{"series:read", "writer:write"}},
		{"single capability", []string{"users:read"}, []string{"users:read"}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := normalizeCapabilities(tc.in); !slices.Equal(got, tc.want) {
				t.Errorf("normalizeCapabilities(%v) = %v, want %v", tc.in, got, tc.want)
			}
		})
	}
}

func assertRole(t *testing.T, role Role, want roleShape) {
	t.Helper()
	if got := shapesOf([]Role{role})[0]; got != want {
		t.Errorf("role = %+v, want %+v", got, want)
	}
	if role.CreatedAt.IsZero() || role.UpdatedAt.IsZero() {
		t.Errorf("role timestamps = (%v, %v), want both non-zero", role.CreatedAt, role.UpdatedAt)
	}
}

func TestUpsertRoleRoundTrip(t *testing.T) {
	env := openTestEnv(t)
	store := env.store
	ctx := t.Context()

	created, err := store.UpsertRole(ctx, Role{
		Name:         " ops ",
		Admin:        "admin",
		Capabilities: []string{" writer:write ", "series:read", "series:read", ""},
	})
	if err != nil {
		t.Fatalf("UpsertRole insert: %v", err)
	}
	assertRole(t, created, roleShape{Name: "ops", Admin: "admin", Capabilities: "series:read,writer:write"})

	got, err := store.GetRole(ctx, " ops ")
	if err != nil {
		t.Fatalf("GetRole(ops): %v", err)
	}
	assertRole(t, got, roleShape{Name: "ops", Admin: "admin", Capabilities: "series:read,writer:write"})

	mustUpsertRole(t, store, "support", "admin", nil)
	updated, err := store.UpsertRole(ctx, Role{Name: "ops", Admin: "support", Capabilities: []string{"users:read"}})
	if err != nil {
		t.Fatalf("UpsertRole update: %v", err)
	}
	assertRole(t, updated, roleShape{Name: "ops", Admin: "support", Capabilities: "users:read"})
	if !updated.CreatedAt.Equal(created.CreatedAt) {
		t.Errorf("updated created_at = %v, want unchanged %v", updated.CreatedAt, created.CreatedAt)
	}

	wantRoles := []roleShape{
		{Name: "admin", Admin: "", Capabilities: "correlations:read,search:read,series:read,users:read,writer:write"},
		{Name: "ops", Admin: "support", Capabilities: "users:read"},
		{Name: "support", Admin: "admin", Capabilities: ""},
	}
	if got := roleShapes(t, store); !slices.Equal(got, wantRoles) {
		t.Errorf("ListRoles = %+v, want %+v", got, wantRoles)
	}
}

func TestRoleTreeRejectsInvalidUpserts(t *testing.T) {
	adminShape := roleShape{
		Name: "admin", Admin: "",
		Capabilities: "correlations:read,search:read,series:read,users:read,writer:write",
	}
	opsShape := roleShape{Name: "ops", Admin: "admin"}
	supportShape := roleShape{Name: "support", Admin: "ops"}
	setupOps := func(t *testing.T, store *Store) {
		mustUpsertRole(t, store, "ops", "admin", nil)
	}
	setupOpsAndSupport := func(t *testing.T, store *Store) {
		mustUpsertRole(t, store, "ops", "admin", nil)
		mustUpsertRole(t, store, "support", "ops", nil)
	}
	cases := []struct {
		name      string
		setup     func(t *testing.T, store *Store)
		upsert    Role
		wantErr   error
		wantRoles []roleShape
	}{
		{
			name: "unknown admin parent", upsert: Role{Name: "orphan", Admin: "nobody"},
			wantErr: ErrUnknownRoleAdmin, wantRoles: []roleShape{adminShape},
		},
		{
			name: "self cycle", upsert: Role{Name: "loop", Admin: "loop"},
			wantErr: ErrRoleCycle, wantRoles: []roleShape{adminShape},
		},
		{
			name: "two node cycle", setup: setupOpsAndSupport,
			upsert:  Role{Name: "ops", Admin: "support"},
			wantErr: ErrRoleCycle, wantRoles: []roleShape{adminShape, opsShape, supportShape},
		},
		{
			name: "cycle through root", setup: setupOps,
			upsert:  Role{Name: "admin", Admin: "ops"},
			wantErr: ErrRoleCycle, wantRoles: []roleShape{adminShape, opsShape},
		},
		{
			name: "second root", upsert: Role{Name: "shadow-root", Admin: ""},
			wantErr: ErrMultipleRoots, wantRoles: []roleShape{adminShape},
		},
		{
			name: "empty name", upsert: Role{Name: "   ", Admin: "admin"},
			wantErr: ErrEmptyRoleName, wantRoles: []roleShape{adminShape},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			env := openTestEnv(t)
			store := env.store
			if tc.setup != nil {
				tc.setup(t, store)
			}
			_, err := store.UpsertRole(t.Context(), tc.upsert)
			if !errors.Is(err, tc.wantErr) {
				t.Errorf("UpsertRole(%+v) error = %v, want %v", tc.upsert, err, tc.wantErr)
			}
			if got := roleShapes(t, store); !slices.Equal(got, tc.wantRoles) {
				t.Errorf("roles after rejected upsert = %+v, want %+v", got, tc.wantRoles)
			}
		})
	}
}

func TestDeleteRoleConstraints(t *testing.T) {
	setupParentChild := func(t *testing.T, store *Store) {
		mustUpsertRole(t, store, "ops", "admin", nil)
		mustUpsertRole(t, store, "support", "ops", nil)
	}
	setupAssignedRole := func(t *testing.T, store *Store) {
		mustUpsertRole(t, store, "ops", "admin", nil)
		mustCreateUser(t, store, CreateUserParams{ID: "u-ops", Email: "ops@example.test", Role: "ops", Actor: "seed"})
	}
	setupAssignedRoot := func(t *testing.T, store *Store) {
		mustCreateUser(t, store, CreateUserParams{ID: "u-admin", Email: "admin@example.test", Role: "admin", Actor: "seed"})
	}
	setupUnusedLeaf := func(t *testing.T, store *Store) {
		mustUpsertRole(t, store, "ops", "admin", nil)
	}
	cases := []struct {
		name       string
		setup      func(t *testing.T, store *Store)
		target     string
		wantErr    error
		wantExists bool
	}{
		{"unknown role", nil, "ghost", ErrRoleNotFound, false},
		{"role with child", setupParentChild, "ops", ErrRoleInUse, true},
		{"role assigned to user", setupAssignedRole, "ops", ErrRoleInUse, true},
		{"root role assigned to user", setupAssignedRoot, "admin", ErrRoleInUse, true},
		{"unused leaf", setupUnusedLeaf, "ops", nil, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			env := openTestEnv(t)
			store := env.store
			if tc.setup != nil {
				tc.setup(t, store)
			}
			err := store.DeleteRole(t.Context(), tc.target)
			if !errors.Is(err, tc.wantErr) {
				t.Errorf("DeleteRole(%q) error = %v, want %v", tc.target, err, tc.wantErr)
			}
			_, getErr := store.GetRole(t.Context(), tc.target)
			gotExists := getErr == nil
			if !gotExists && !errors.Is(getErr, ErrRoleNotFound) {
				t.Errorf("GetRole(%q) error = %v, want nil or %v", tc.target, getErr, ErrRoleNotFound)
			}
			if gotExists != tc.wantExists {
				t.Errorf("DeleteRole(%q) role exists = %v, want %v", tc.target, gotExists, tc.wantExists)
			}
		})
	}
}
