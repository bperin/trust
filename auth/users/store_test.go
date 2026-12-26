package users

import (
	"context"
	"encoding/hex"
	"errors"
	"slices"
	"strings"
	"sync"
	"testing"
)

type userView struct {
	ID           string
	Email        string
	DisplayName  string
	PasswordHash string
	Role         string
	Status       string
	AuthVersion  int32
}

func viewOf(user User) userView {
	return userView{
		ID:           user.ID,
		Email:        user.Email,
		DisplayName:  user.DisplayName,
		PasswordHash: user.PasswordHash,
		Role:         user.Role,
		Status:       user.Status,
		AuthVersion:  user.AuthVersion,
	}
}

type userLookup struct {
	name    string
	lookup  func(context.Context, *Store) (User, error)
	wantID  string
	wantErr error
}

type userMutation struct {
	name  string
	apply func() (User, error)
	want  userView
}

func TestNormalizeEmail(t *testing.T) {
	cases := []struct {
		name string
		in   string
		want string
	}{
		{"mixed case", "User@Example.Test", "user@example.test"},
		{"surrounding whitespace", "  user@example.test  ", "user@example.test"},
		{"mixed case and whitespace", " USER@Example.TEST ", "user@example.test"},
		{"blank", "   ", ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := normalizeEmail(tc.in); got != tc.want {
				t.Errorf("normalizeEmail(%q) = %q, want %q", tc.in, got, tc.want)
			}
		})
	}
}

func TestUserLookupsAndList(t *testing.T) {
	env := openTestEnv(t)
	store := env.store
	ctx := t.Context()

	mustUpsertRole(t, store, "viewer", "admin", []string{"series:read"})
	mustUpsertRole(t, store, "editor", "admin", []string{"series:read", "writer:write"})

	created := mustCreateUser(t, store, CreateUserParams{
		ID:           "u-alice",
		Email:        " Alice@Example.Test ",
		DisplayName:  "Alice",
		PasswordHash: "hash-1",
		Role:         "viewer",
		Actor:        "seed",
	})
	wantCreated := userView{
		ID: "u-alice", Email: "alice@example.test", DisplayName: "Alice",
		PasswordHash: "hash-1", Role: "viewer", Status: string(StatusActive), AuthVersion: 1,
	}
	if got := viewOf(created); got != wantCreated {
		t.Errorf("created user = %+v, want %+v", got, wantCreated)
	}
	if created.CreatedAt.IsZero() || created.UpdatedAt.IsZero() {
		t.Errorf("created timestamps = (%v, %v), want both non-zero", created.CreatedAt, created.UpdatedAt)
	}

	mustCreateUser(t, store, CreateUserParams{
		ID: "u-bob", Email: "bob@example.test", DisplayName: "Bob", Role: "editor", Actor: "seed",
	})

	lookups := []userLookup{
		{"get by id", func(ctx context.Context, s *Store) (User, error) {
			return s.GetUser(ctx, "u-alice")
		}, "u-alice", nil},
		{"get by email", func(ctx context.Context, s *Store) (User, error) {
			return s.GetUserByEmail(ctx, "alice@example.test")
		}, "u-alice", nil},
		{"get by mixed-case email", func(ctx context.Context, s *Store) (User, error) {
			return s.GetUserByEmail(ctx, " ALICE@Example.TEST ")
		}, "u-alice", nil},
		{"get by unknown id", func(ctx context.Context, s *Store) (User, error) {
			return s.GetUser(ctx, "u-ghost")
		}, "", ErrUserNotFound},
		{"get by unknown email", func(ctx context.Context, s *Store) (User, error) {
			return s.GetUserByEmail(ctx, "ghost@example.test")
		}, "", ErrUserNotFound},
	}
	for _, tc := range lookups {
		t.Run(tc.name, func(t *testing.T) {
			got, err := tc.lookup(ctx, store)
			if !errors.Is(err, tc.wantErr) {
				t.Errorf("%s error = %v, want %v", tc.name, err, tc.wantErr)
			}
			if got.ID != tc.wantID {
				t.Errorf("%s ID = %q, want %q", tc.name, got.ID, tc.wantID)
			}
		})
	}

	wantIDs := []string{"u-alice", "u-bob"}
	if got := listUserIDs(t, store); !slices.Equal(got, wantIDs) {
		t.Errorf("ListUsers IDs = %v, want %v", got, wantIDs)
	}
}

func TestUserMutationsRoundTrip(t *testing.T) {
	env := openTestEnv(t)
	store := env.store
	ctx := t.Context()
	mustUpsertRole(t, store, "viewer", "admin", []string{"series:read"})
	mustUpsertRole(t, store, "editor", "admin", []string{"series:read", "writer:write"})
	mustCreateUser(t, store, CreateUserParams{
		ID: "u-alice", Email: "alice@example.test", DisplayName: "Alice",
		PasswordHash: "hash-1", Role: "viewer", Actor: "seed",
	})

	mutations := []userMutation{
		{
			name: "update password",
			apply: func() (User, error) {
				return store.UpdateUserPassword(ctx, "u-alice", "hash-2", "op-1")
			},
			want: userView{
				ID: "u-alice", Email: "alice@example.test", DisplayName: "Alice",
				PasswordHash: "hash-2", Role: "viewer", Status: string(StatusActive), AuthVersion: 2,
			},
		},
		{
			name: "update role",
			apply: func() (User, error) {
				return store.UpdateUserRole(ctx, "u-alice", "editor", "op-1")
			},
			want: userView{
				ID: "u-alice", Email: "alice@example.test", DisplayName: "Alice",
				PasswordHash: "hash-2", Role: "editor", Status: string(StatusActive), AuthVersion: 3,
			},
		},
		{
			name: "update status",
			apply: func() (User, error) {
				return store.UpdateUserStatus(ctx, "u-alice", StatusDisabled, "op-1")
			},
			want: userView{
				ID: "u-alice", Email: "alice@example.test", DisplayName: "Alice",
				PasswordHash: "hash-2", Role: "editor", Status: string(StatusDisabled), AuthVersion: 4,
			},
		},
		{
			name: "update display name",
			apply: func() (User, error) {
				return store.UpdateUserDisplayName(ctx, "u-alice", "Alice Cooper", "op-1")
			},
			want: userView{
				ID: "u-alice", Email: "alice@example.test", DisplayName: "Alice Cooper",
				PasswordHash: "hash-2", Role: "editor", Status: string(StatusDisabled), AuthVersion: 4,
			},
		},
	}
	for _, tc := range mutations {
		t.Run(tc.name, func(t *testing.T) {
			updated, err := tc.apply()
			if err != nil {
				t.Fatalf("%s: %v", tc.name, err)
			}
			if got := viewOf(updated); got != tc.want {
				t.Errorf("%s returned %+v, want %+v", tc.name, got, tc.want)
			}
			fresh, err := store.GetUser(ctx, "u-alice")
			if err != nil {
				t.Fatalf("GetUser after %s: %v", tc.name, err)
			}
			if got := viewOf(fresh); got != tc.want {
				t.Errorf("stored user after %s = %+v, want %+v", tc.name, got, tc.want)
			}
		})
	}
}

func TestUserDeleteRoundTrip(t *testing.T) {
	env := openTestEnv(t)
	store := env.store
	ctx := t.Context()
	mustUpsertRole(t, store, "viewer", "admin", []string{"series:read"})
	mustCreateUser(t, store, CreateUserParams{
		ID: "u-alice", Email: "alice@example.test", DisplayName: "Alice", Role: "viewer", Actor: "seed",
	})
	mustCreateUser(t, store, CreateUserParams{
		ID: "u-bob", Email: "bob@example.test", DisplayName: "Bob", Role: "viewer", Actor: "seed",
	})

	if err := store.DeleteUser(ctx, "u-alice", "op-1"); err != nil {
		t.Fatalf("DeleteUser: %v", err)
	}
	if _, err := store.GetUser(ctx, "u-alice"); !errors.Is(err, ErrUserNotFound) {
		t.Errorf("GetUser after delete error = %v, want %v", err, ErrUserNotFound)
	}
	if _, err := store.GetUserByEmail(ctx, "alice@example.test"); !errors.Is(err, ErrUserNotFound) {
		t.Errorf("GetUserByEmail after delete error = %v, want %v", err, ErrUserNotFound)
	}
	wantIDs := []string{"u-bob"}
	if got := listUserIDs(t, store); !slices.Equal(got, wantIDs) {
		t.Errorf("ListUsers IDs after delete = %v, want %v", got, wantIDs)
	}
	wantEvents := []string{"user.created", "user.deleted"}
	if got := eventKinds(listEvents(t, store, "u-alice")); !slices.Equal(got, wantEvents) {
		t.Errorf("audit kinds after delete = %v, want %v", got, wantEvents)
	}
}

func isUUIDv4(value string) bool {
	groups := strings.Split(value, "-")
	wantLengths := []int{8, 4, 4, 4, 12}
	if len(groups) != len(wantLengths) {
		return false
	}
	for i, group := range groups {
		if len(group) != wantLengths[i] {
			return false
		}
	}
	if groups[2][0] != '4' || !strings.ContainsRune("89ab", rune(groups[3][0])) {
		return false
	}
	for _, group := range groups {
		if _, err := hex.DecodeString(group); err != nil {
			return false
		}
	}
	return true
}

func TestCreateUserDefaultsAndUUID(t *testing.T) {
	env := openTestEnv(t)
	store := env.store

	generated := mustCreateUser(t, store, CreateUserParams{
		Email: "  New.User@Example.Test ", Role: "admin",
	})
	if !isUUIDv4(generated.ID) {
		t.Errorf("generated ID = %q, want a version 4 UUID", generated.ID)
	}
	want := userView{
		ID: generated.ID, Email: "new.user@example.test", DisplayName: "", PasswordHash: "",
		Role: "admin", Status: string(StatusActive), AuthVersion: 1,
	}
	if got := viewOf(generated); got != want {
		t.Errorf("generated user = %+v, want %+v", got, want)
	}

	explicit := mustCreateUser(t, store, CreateUserParams{
		ID: "  u-explicit  ", Email: "explicit@example.test", DisplayName: "Explicit", Role: "admin",
	})
	if explicit.ID != "u-explicit" {
		t.Errorf("explicit ID = %q, want %q", explicit.ID, "u-explicit")
	}
	byEmail, err := store.GetUserByEmail(t.Context(), "EXPLICIT@example.test")
	if err != nil {
		t.Fatalf("GetUserByEmail: %v", err)
	}
	if byEmail.ID != explicit.ID {
		t.Errorf("GetUserByEmail ID = %q, want %q", byEmail.ID, explicit.ID)
	}
}

func TestCreateUserValidation(t *testing.T) {
	env := openTestEnv(t)
	store := env.store
	cases := []struct {
		name    string
		params  CreateUserParams
		wantErr error
	}{
		{"empty email", CreateUserParams{Email: "   ", Role: "viewer"}, ErrInvalidEmail},
		{"unknown role", CreateUserParams{Email: "a@example.test", Role: "ghost"}, ErrRoleNotFound},
		{"empty role", CreateUserParams{Email: "b@example.test"}, ErrRoleNotFound},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := store.CreateUser(t.Context(), tc.params)
			if !errors.Is(err, tc.wantErr) {
				t.Errorf("CreateUser(%+v) error = %v, want %v", tc.params, err, tc.wantErr)
			}
		})
	}
	if got := listUserIDs(t, store); len(got) != 0 {
		t.Errorf("users after rejected creates = %v, want none", got)
	}
}

func TestEmailUniqueness(t *testing.T) {
	env := openTestEnv(t)
	store := env.store
	mustUpsertRole(t, store, "viewer", "admin", nil)
	mustCreateUser(t, store, CreateUserParams{
		ID: "u-first", Email: "case@test.dev", Role: "viewer", Actor: "seed",
	})

	cases := []struct {
		name  string
		email string
	}{
		{"exact duplicate", "case@test.dev"},
		{"case variant", "case@test.dev"},
		{"whitespace variant", "  case@test.dev  "},
		{"mixed-case variant", "CASE@TEST.DEV"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := store.CreateUser(t.Context(), CreateUserParams{
				Email: tc.email, Role: "viewer", Actor: "seed",
			})
			if !errors.Is(err, ErrEmailTaken) {
				t.Errorf("CreateUser(%q) error = %v, want %v", tc.email, err, ErrEmailTaken)
			}
		})
	}
	wantIDs := []string{"u-first"}
	if got := listUserIDs(t, store); !slices.Equal(got, wantIDs) {
		t.Errorf("ListUsers IDs after duplicate attempts = %v, want %v", got, wantIDs)
	}
	if got := eventKinds(listEvents(t, store, "u-first")); !slices.Equal(got, []string{"user.created"}) {
		t.Errorf("audit kinds after duplicate attempts = %v, want [user.created]", got)
	}
}

func TestConcurrentCreateSameEmail(t *testing.T) {
	env := openTestEnv(t)
	store := env.store
	ctx := t.Context()
	ids := []string{"u-race-1", "u-race-2"}
	errs := make([]error, len(ids))
	start := make(chan struct{})
	var wg sync.WaitGroup
	for i, id := range ids {
		wg.Add(1)
		go func(i int, id string) {
			defer wg.Done()
			<-start
			_, errs[i] = store.CreateUser(ctx, CreateUserParams{
				ID: id, Email: "race@example.test", Role: "admin", Actor: "seed",
			})
		}(i, id)
	}
	close(start)
	wg.Wait()

	successes, taken := 0, 0
	for i, err := range errs {
		switch {
		case err == nil:
			successes++
		case errors.Is(err, ErrEmailTaken):
			taken++
		default:
			t.Errorf("goroutine %d CreateUser error = %v, want nil or %v", i, err, ErrEmailTaken)
		}
	}
	if successes != 1 || taken != 1 {
		t.Errorf("concurrent creates: successes=%d taken=%d, want 1 and 1", successes, taken)
	}
	if got := listUserIDs(t, store); len(got) != 1 {
		t.Errorf("users after concurrent creates = %v, want exactly one", got)
	}
}
