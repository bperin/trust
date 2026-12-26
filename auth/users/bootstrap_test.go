package users

import (
	"errors"
	"slices"
	"testing"

	"github.com/bperin/trust/auth/password"
)

func TestBootstrapAdminIgnoresEmptySpec(t *testing.T) {
	env := openTestEnv(t)
	for _, spec := range []string{"", "   "} {
		user, changed, err := BootstrapAdmin(t.Context(), env.store, spec)
		if err != nil {
			t.Errorf("BootstrapAdmin(%q) error = %v, want nil", spec, err)
		}
		if changed {
			t.Errorf("BootstrapAdmin(%q) changed = true, want false", spec)
		}
		if user.ID != "" {
			t.Errorf("BootstrapAdmin(%q) user id = %q, want empty", spec, user.ID)
		}
	}
	if got := listUserIDs(t, env.store); len(got) != 0 {
		t.Errorf("users after empty bootstrap = %v, want none", got)
	}
}

func TestBootstrapAdminRejectsMalformedSpec(t *testing.T) {
	env := openTestEnv(t)
	cases := []struct {
		name string
		spec string
	}{
		{"missing separator", "admin@example.test"},
		{"empty email", ":secret"},
		{"empty password", "admin@example.test:"},
		{"whitespace email", "   :secret"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			user, changed, err := BootstrapAdmin(t.Context(), env.store, tc.spec)
			if !errors.Is(err, ErrInvalidBootstrapAdmin) {
				t.Errorf("BootstrapAdmin(%q) error = %v, want %v", tc.spec, err, ErrInvalidBootstrapAdmin)
			}
			if changed {
				t.Errorf("BootstrapAdmin(%q) changed = true, want false", tc.spec)
			}
			if user.ID != "" {
				t.Errorf("BootstrapAdmin(%q) user id = %q, want empty", tc.spec, user.ID)
			}
		})
	}
	if got := listUserIDs(t, env.store); len(got) != 0 {
		t.Errorf("users after malformed bootstrap = %v, want none", got)
	}
}

func TestBootstrapAdminCreatesRootAdminOnce(t *testing.T) {
	env := openTestEnv(t)
	store := env.store
	const spec = "Admin@Example.Test:s3cret-pass"
	admin, changed, err := BootstrapAdmin(t.Context(), store, spec)
	if err != nil {
		t.Fatalf("BootstrapAdmin: %v", err)
	}
	if !changed {
		t.Error("first BootstrapAdmin changed = false, want true")
	}
	assertBootstrapUser(t, admin)
	assertBootstrapEvent(t, store, admin)
	assertBootstrapIdempotent(t, store, admin)
}

func assertBootstrapUser(t *testing.T, admin User) {
	t.Helper()
	if got, want := admin.Email, "admin@example.test"; got != want {
		t.Errorf("bootstrap email = %q, want %q", got, want)
	}
	if got, want := admin.Role, "admin"; got != want {
		t.Errorf("bootstrap role = %q, want root role %q", got, want)
	}
	if got, want := admin.Status, string(StatusActive); got != want {
		t.Errorf("bootstrap status = %q, want %q", got, want)
	}
	if admin.PasswordHash == "s3cret-pass" || admin.PasswordHash == "" {
		t.Errorf("bootstrap password hash = %q, want a bcrypt hash", admin.PasswordHash)
	}
	if err := password.Verify(admin.PasswordHash, "s3cret-pass"); err != nil {
		t.Errorf("bootstrap password does not verify: %v", err)
	}
}

func assertBootstrapEvent(t *testing.T, store *Store, admin User) {
	t.Helper()
	events := listEvents(t, store, admin.ID)
	if got, want := eventKinds(events), []string{string(EventCreated)}; !slices.Equal(got, want) {
		t.Errorf("bootstrap events = %v, want %v", got, want)
		return
	}
	if got, want := events[0].Actor, BootstrapActor; got != want {
		t.Errorf("bootstrap event actor = %q, want %q", got, want)
	}
}

func assertBootstrapIdempotent(t *testing.T, store *Store, admin User) {
	t.Helper()
	again, changedAgain, err := BootstrapAdmin(t.Context(), store, "other-admin@example.test:other-pass")
	if err != nil {
		t.Fatalf("second BootstrapAdmin: %v", err)
	}
	if changedAgain {
		t.Error("second BootstrapAdmin changed = true, want false")
	}
	if got, want := again.ID, admin.ID; got != want {
		t.Errorf("second BootstrapAdmin user id = %q, want existing admin %q", got, want)
	}
	users, err := store.ListUsers(t.Context())
	if err != nil {
		t.Fatalf("ListUsers: %v", err)
	}
	if len(users) != 1 {
		t.Fatalf("users after second bootstrap = %d, want 1", len(users))
	}
	if users[0].PasswordHash != admin.PasswordHash {
		t.Error("second bootstrap replaced the stored password hash")
	}
	if err := password.Verify(users[0].PasswordHash, "s3cret-pass"); err != nil {
		t.Errorf("original bootstrap password no longer verifies: %v", err)
	}
}

func TestBootstrapAdminPromotesExistingEmail(t *testing.T) {
	env := openTestEnv(t)
	store := env.store
	mustUpsertRole(t, store, "viewer", "admin", []string{"series:read"})
	existing := mustCreateUser(t, store, CreateUserParams{
		Email: "viewer@example.test", PasswordHash: mustHashPassword(t, "old-password"), Role: "viewer",
	})
	admin, changed, err := BootstrapAdmin(t.Context(), store, "viewer@example.test:new-password")
	if err != nil {
		t.Fatalf("BootstrapAdmin: %v", err)
	}
	if !changed {
		t.Error("BootstrapAdmin changed = false, want true for promotion")
	}
	if got, want := admin.ID, existing.ID; got != want {
		t.Errorf("promoted user id = %q, want existing user %q", got, want)
	}
	if got, want := admin.Role, "admin"; got != want {
		t.Errorf("promoted role = %q, want %q", got, want)
	}
	if got, want := admin.Status, string(StatusActive); got != want {
		t.Errorf("promoted status = %q, want %q", got, want)
	}
	if err := password.Verify(admin.PasswordHash, "new-password"); err != nil {
		t.Errorf("bootstrap password does not verify: %v", err)
	}
	if users, err := store.ListUsers(t.Context()); err != nil || len(users) != 1 {
		t.Errorf("users after promotion = %d (err %v), want 1", len(users), err)
	}
}

func TestBootstrapAdminCreatesAdminBesideNonAdmins(t *testing.T) {
	env := openTestEnv(t)
	store := env.store
	mustUpsertRole(t, store, "viewer", "admin", []string{"series:read"})
	mustCreateUser(t, store, CreateUserParams{
		Email: "viewer@example.test", PasswordHash: mustHashPassword(t, "viewer-pass"), Role: "viewer",
	})
	admin, changed, err := BootstrapAdmin(t.Context(), store, "root@example.test:root-pass")
	if err != nil {
		t.Fatalf("BootstrapAdmin: %v", err)
	}
	if !changed {
		t.Error("BootstrapAdmin changed = false, want true when no root admin exists")
	}
	if got, want := admin.Role, "admin"; got != want {
		t.Errorf("created role = %q, want %q", got, want)
	}
	if got, want := admin.Email, "root@example.test"; got != want {
		t.Errorf("created email = %q, want %q", got, want)
	}
	if users, err := store.ListUsers(t.Context()); err != nil || len(users) != 2 {
		t.Errorf("users after bootstrap = %d (err %v), want 2", len(users), err)
	}
}
