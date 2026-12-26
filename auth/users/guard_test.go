package users

import (
	"context"
	"errors"
	"slices"
	"sync"
	"testing"
)

type adminOp struct {
	name string
	run  func(context.Context, *Store, string) error
}

func lastAdminOps() []adminOp {
	return []adminOp{
		{"demote", func(ctx context.Context, store *Store, id string) error {
			_, err := store.UpdateUserRole(ctx, id, "viewer", "operator")
			return err
		}},
		{"deactivate", func(ctx context.Context, store *Store, id string) error {
			_, err := store.UpdateUserStatus(ctx, id, StatusDisabled, "operator")
			return err
		}},
		{"delete", func(ctx context.Context, store *Store, id string) error {
			return store.DeleteUser(ctx, id, "operator")
		}},
	}
}

func sameUserState(want, got User) bool {
	return viewOf(want) == viewOf(got) &&
		want.CreatedAt.Equal(got.CreatedAt) &&
		want.UpdatedAt.Equal(got.UpdatedAt)
}

func sameUsers(want, got []User) bool {
	if len(want) != len(got) {
		return false
	}
	for i := range want {
		if !sameUserState(want[i], got[i]) {
			return false
		}
	}
	return true
}

func sameEvents(want, got []UserEvent) bool {
	if len(want) != len(got) {
		return false
	}
	for i := range want {
		if want[i].ID != got[i].ID || want[i].UserID != got[i].UserID ||
			want[i].Kind != got[i].Kind || want[i].Actor != got[i].Actor ||
			string(want[i].Detail) != string(got[i].Detail) ||
			!want[i].CreatedAt.Equal(got[i].CreatedAt) {
			return false
		}
	}
	return true
}

func assertAdminUnchanged(t *testing.T, store *Store, admin User, usersBefore []User, rolesBefore []Role, eventsBefore []UserEvent) {
	t.Helper()
	fresh, err := store.GetUser(t.Context(), admin.ID)
	if err != nil {
		t.Fatalf("GetUser after rejected transition: %v", err)
	}
	if !sameUserState(admin, fresh) {
		t.Errorf("admin after rejected transition = %+v, want unchanged %+v", fresh, admin)
	}
	usersAfter, err := store.ListUsers(t.Context())
	if err != nil {
		t.Fatalf("ListUsers: %v", err)
	}
	if !sameUsers(usersBefore, usersAfter) {
		t.Errorf("users after rejected transition = %+v, want unchanged %+v", usersAfter, usersBefore)
	}
	rolesAfter, err := store.ListRoles(t.Context())
	if err != nil {
		t.Fatalf("ListRoles: %v", err)
	}
	if got, want := shapesOf(rolesAfter), shapesOf(rolesBefore); !slices.Equal(got, want) {
		t.Errorf("roles after rejected transition = %+v, want unchanged %+v", got, want)
	}
	eventsAfter := listEvents(t, store, admin.ID)
	if !sameEvents(eventsBefore, eventsAfter) {
		t.Errorf("audit events after rejected transition = %d rows, want %d unchanged rows", len(eventsAfter), len(eventsBefore))
	}
	if got := activeRootUsers(t, store, "admin"); got != 1 {
		t.Errorf("active root admins after rejected transition = %d, want 1", got)
	}
}

func TestLastActiveAdminGuardRejects(t *testing.T) {
	env := openTestEnv(t)
	store := env.store
	ctx := t.Context()
	mustUpsertRole(t, store, "viewer", "admin", []string{"series:read"})
	mustUpsertRole(t, store, "ops", "admin", []string{"users:read"})
	admin := mustCreateUser(t, store, CreateUserParams{
		ID: "u-admin", Email: "admin@example.test", Role: "admin", Actor: "seeder",
	})
	mustCreateUser(t, store, CreateUserParams{ID: "u-ops", Email: "ops@example.test", Role: "ops", Actor: "seeder"})
	mustCreateUser(t, store, CreateUserParams{ID: "u-viewer", Email: "viewer@example.test", Role: "viewer", Actor: "seeder"})

	usersBefore, err := store.ListUsers(ctx)
	if err != nil {
		t.Fatalf("ListUsers: %v", err)
	}
	rolesBefore, err := store.ListRoles(ctx)
	if err != nil {
		t.Fatalf("ListRoles: %v", err)
	}
	eventsBefore := listEvents(t, store, admin.ID)
	if len(eventsBefore) != 1 {
		t.Fatalf("admin events before guard attempts = %d, want 1", len(eventsBefore))
	}

	for _, op := range lastAdminOps() {
		t.Run(op.name, func(t *testing.T) {
			if err := op.run(ctx, store, admin.ID); !errors.Is(err, ErrLastAdmin) {
				t.Errorf("%s last active admin error = %v, want %v", op.name, err, ErrLastAdmin)
			}
			assertAdminUnchanged(t, store, admin, usersBefore, rolesBefore, eventsBefore)
		})
	}
}

type secondAdminCase struct {
	name        string
	run         func(context.Context, *Store, string) (User, error)
	wantRole    string
	wantStatus  string
	wantVersion int32
	wantKind    EventKind
	wantDetail  string
	wantGone    bool
}

func secondAdminCases() []secondAdminCase {
	return []secondAdminCase{
		{
			name: "demote", wantRole: "viewer", wantStatus: string(StatusActive), wantVersion: 2,
			wantKind: EventRoleChanged, wantDetail: `{"from":"admin","to":"viewer"}`,
			run: func(ctx context.Context, store *Store, id string) (User, error) {
				return store.UpdateUserRole(ctx, id, "viewer", "operator")
			},
		},
		{
			name: "deactivate", wantRole: "admin", wantStatus: string(StatusDisabled), wantVersion: 2,
			wantKind: EventStatusChanged, wantDetail: `{"from":"active","to":"disabled"}`,
			run: func(ctx context.Context, store *Store, id string) (User, error) {
				return store.UpdateUserStatus(ctx, id, StatusDisabled, "operator")
			},
		},
		{
			name: "delete", wantGone: true,
			wantKind: EventDeleted, wantDetail: `{"email":"admin1@example.test","role":"admin"}`,
			run: func(ctx context.Context, store *Store, id string) (User, error) {
				return User{}, store.DeleteUser(ctx, id, "operator")
			},
		},
	}
}

func assertUserRole(t *testing.T, user User, wantRole string, wantVersion int32) {
	t.Helper()
	if user.Role != wantRole || user.AuthVersion != wantVersion {
		t.Errorf("user role/version = %q/%d, want %q/%d", user.Role, user.AuthVersion, wantRole, wantVersion)
	}
}

func assertTransitionResult(t *testing.T, store *Store, updated User, tc secondAdminCase) {
	t.Helper()
	if tc.wantGone {
		if _, err := store.GetUser(t.Context(), "u-admin-1"); !errors.Is(err, ErrUserNotFound) {
			t.Errorf("GetUser after %s error = %v, want %v", tc.name, err, ErrUserNotFound)
		}
		return
	}
	want := userView{
		ID: "u-admin-1", Email: "admin1@example.test", Role: tc.wantRole,
		Status: tc.wantStatus, AuthVersion: tc.wantVersion,
	}
	if got := viewOf(updated); got != want {
		t.Errorf("%s returned %+v, want %+v", tc.name, got, want)
	}
	fresh, err := store.GetUser(t.Context(), "u-admin-1")
	if err != nil {
		t.Fatalf("GetUser after %s: %v", tc.name, err)
	}
	if got := viewOf(fresh); got != want {
		t.Errorf("stored user after %s = %+v, want %+v", tc.name, got, want)
	}
}

func assertSurvivingAdmin(t *testing.T, store *Store) {
	t.Helper()
	survivor, err := store.GetUser(t.Context(), "u-admin-2")
	if err != nil {
		t.Fatalf("GetUser survivor: %v", err)
	}
	if survivor.Role != "admin" || survivor.Status != string(StatusActive) || survivor.AuthVersion != 1 {
		t.Errorf("surviving admin = role %q status %q version %d, want admin/active/1",
			survivor.Role, survivor.Status, survivor.AuthVersion)
	}
}

func runSecondAdminCase(t *testing.T, tc secondAdminCase) {
	t.Helper()
	env := openTestEnv(t)
	store := env.store
	ctx := t.Context()
	mustUpsertRole(t, store, "viewer", "admin", []string{"series:read"})
	admin := mustCreateUser(t, store, CreateUserParams{
		ID: "u-admin-1", Email: "admin1@example.test", Role: "admin", Actor: "seeder",
	})
	mustCreateUser(t, store, CreateUserParams{
		ID: "u-admin-2", Email: "admin2@example.test", Role: "admin", Actor: "seeder",
	})

	updated, err := tc.run(ctx, store, admin.ID)
	if err != nil {
		t.Fatalf("%s with a second admin: %v", tc.name, err)
	}
	assertTransitionResult(t, store, updated, tc)
	if got := activeRootUsers(t, store, "admin"); got != 1 {
		t.Errorf("active root admins after %s = %d, want 1", tc.name, got)
	}
	events := listEvents(t, store, admin.ID)
	assertEvent(t, events[len(events)-1], tc.wantKind, "operator", tc.wantDetail)
	assertSurvivingAdmin(t, store)
}

func TestLastAdminGuardAllowsSecondAdmin(t *testing.T) {
	for _, tc := range secondAdminCases() {
		t.Run(tc.name, func(t *testing.T) {
			runSecondAdminCase(t, tc)
		})
	}
}

func TestPromoteThenDemoteLeavesActiveAdmin(t *testing.T) {
	env := openTestEnv(t)
	store := env.store
	ctx := t.Context()
	mustUpsertRole(t, store, "viewer", "admin", []string{"series:read"})
	admin := mustCreateUser(t, store, CreateUserParams{
		ID: "u-admin", Email: "admin@example.test", Role: "admin", Actor: "seeder",
	})
	viewer := mustCreateUser(t, store, CreateUserParams{
		ID: "u-viewer", Email: "viewer@example.test", Role: "viewer", Actor: "seeder",
	})

	promoted, err := store.UpdateUserRole(ctx, viewer.ID, "admin", "operator")
	if err != nil {
		t.Fatalf("promote viewer: %v", err)
	}
	assertUserRole(t, promoted, "admin", 2)
	demoted, err := store.UpdateUserRole(ctx, admin.ID, "viewer", "operator")
	if err != nil {
		t.Fatalf("demote original admin after promotion: %v", err)
	}
	assertUserRole(t, demoted, "viewer", 2)
	if got := activeRootUsers(t, store, "admin"); got != 1 {
		t.Errorf("active root admins = %d, want 1", got)
	}
	remaining, err := store.GetUser(ctx, viewer.ID)
	if err != nil {
		t.Fatalf("GetUser promoted admin: %v", err)
	}
	if remaining.Role != "admin" || remaining.Status != string(StatusActive) {
		t.Errorf("remaining admin = role %q status %q, want admin/active", remaining.Role, remaining.Status)
	}
}

func TestGuardIgnoresNonRootAndInactiveUsers(t *testing.T) {
	cases := []struct {
		name  string
		setup func(t *testing.T, store *Store)
	}{
		{
			name: "child role holder does not count",
			setup: func(t *testing.T, store *Store) {
				mustUpsertRole(t, store, "ops", "admin", []string{"users:read"})
				mustCreateUser(t, store, CreateUserParams{
					ID: "u-ops", Email: "ops@example.test", Role: "ops", Actor: "seeder",
				})
			},
		},
		{
			name: "inactive second admin does not count",
			setup: func(t *testing.T, store *Store) {
				second := mustCreateUser(t, store, CreateUserParams{
					ID: "u-admin-2", Email: "admin2@example.test", Role: "admin", Actor: "seeder",
				})
				if _, err := store.UpdateUserStatus(t.Context(), second.ID, StatusDisabled, "operator"); err != nil {
					t.Fatalf("deactivate second admin: %v", err)
				}
			},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			env := openTestEnv(t)
			store := env.store
			ctx := t.Context()
			mustUpsertRole(t, store, "viewer", "admin", []string{"series:read"})
			admin := mustCreateUser(t, store, CreateUserParams{
				ID: "u-admin-1", Email: "admin1@example.test", Role: "admin", Actor: "seeder",
			})
			tc.setup(t, store)

			if _, err := store.UpdateUserRole(ctx, admin.ID, "viewer", "operator"); !errors.Is(err, ErrLastAdmin) {
				t.Errorf("demote last active root admin error = %v, want %v", err, ErrLastAdmin)
			}
			fresh, err := store.GetUser(ctx, admin.ID)
			if err != nil {
				t.Fatalf("GetUser: %v", err)
			}
			if fresh.Role != "admin" || fresh.Status != string(StatusActive) || fresh.AuthVersion != admin.AuthVersion {
				t.Errorf("admin after rejected demote = role %q status %q version %d, want admin/active/%d",
					fresh.Role, fresh.Status, fresh.AuthVersion, admin.AuthVersion)
			}
		})
	}
}

func TestLastAdminNoopTransitionsAllowed(t *testing.T) {
	env := openTestEnv(t)
	store := env.store
	ctx := t.Context()
	mustUpsertRole(t, store, "viewer", "admin", []string{"series:read"})
	admin := mustCreateUser(t, store, CreateUserParams{
		ID: "u-admin", Email: "admin@example.test", Role: "admin", Actor: "seeder",
	})

	sameRole, err := store.UpdateUserRole(ctx, admin.ID, "admin", "operator")
	if err != nil {
		t.Fatalf("re-set root role on last admin: %v", err)
	}
	if sameRole.Role != "admin" || sameRole.AuthVersion != admin.AuthVersion+1 {
		t.Errorf("re-set root role = role %q version %d, want admin/%d", sameRole.Role, sameRole.AuthVersion, admin.AuthVersion+1)
	}
	sameStatus, err := store.UpdateUserStatus(ctx, admin.ID, StatusActive, "operator")
	if err != nil {
		t.Fatalf("re-set active status on last admin: %v", err)
	}
	if sameStatus.Status != string(StatusActive) || sameStatus.AuthVersion != admin.AuthVersion+2 {
		t.Errorf("re-set active status = %q version %d, want %q/%d", sameStatus.Status, sameStatus.AuthVersion, StatusActive, admin.AuthVersion+2)
	}
	if got := activeRootUsers(t, store, "admin"); got != 1 {
		t.Errorf("active root admins = %d, want 1", got)
	}
	if _, err := store.UpdateUserRole(ctx, admin.ID, "viewer", "operator"); !errors.Is(err, ErrLastAdmin) {
		t.Errorf("demote after no-op updates error = %v, want %v", err, ErrLastAdmin)
	}
}

func demoteConcurrently(ctx context.Context, store *Store, ids []string) []error {
	errs := make([]error, len(ids))
	start := make(chan struct{})
	var wg sync.WaitGroup
	for i, id := range ids {
		wg.Add(1)
		go func(i int, id string) {
			defer wg.Done()
			<-start
			_, errs[i] = store.UpdateUserRole(ctx, id, "viewer", "operator")
		}(i, id)
	}
	close(start)
	wg.Wait()
	return errs
}

func countDemotionOutcomes(t *testing.T, errs []error) (successes, lastAdmin, successIndex int) {
	t.Helper()
	successIndex = -1
	for i, err := range errs {
		switch {
		case err == nil:
			successes++
			successIndex = i
		case errors.Is(err, ErrLastAdmin):
			lastAdmin++
		default:
			t.Errorf("goroutine %d demote error = %v, want nil or %v", i, err, ErrLastAdmin)
		}
	}
	return successes, lastAdmin, successIndex
}

type demotionWant struct {
	role    string
	version int32
}

func demotionWants(ids []string, successIndex int) map[string]demotionWant {
	wants := make(map[string]demotionWant, len(ids))
	for i, id := range ids {
		if i == successIndex {
			wants[id] = demotionWant{role: "viewer", version: 2}
			continue
		}
		wants[id] = demotionWant{role: "admin", version: 1}
	}
	return wants
}

func assertDemotionState(t *testing.T, store *Store, wants map[string]demotionWant) {
	t.Helper()
	if got := activeRootUsers(t, store, "admin"); got != 1 {
		t.Errorf("active root admins after concurrent demotions = %d, want 1", got)
	}
	users, err := store.ListUsers(t.Context())
	if err != nil {
		t.Fatalf("ListUsers: %v", err)
	}
	if len(users) != len(wants) {
		t.Errorf("users after concurrent demotions = %d, want %d", len(users), len(wants))
	}
	for _, user := range users {
		want, ok := wants[user.ID]
		if !ok {
			t.Errorf("unexpected user after concurrent demotions: id=%q", user.ID)
			continue
		}
		if user.Role != want.role || user.AuthVersion != want.version {
			t.Errorf("user %s after concurrent demotions = role %q version %d, want %q/%d",
				user.ID, user.Role, user.AuthVersion, want.role, want.version)
		}
	}
}

func assertDemotionEvents(t *testing.T, store *Store, ids []string, successIndex int) {
	t.Helper()
	for i, id := range ids {
		wantKinds := []string{"user.created"}
		if i == successIndex {
			wantKinds = append(wantKinds, "user.role_changed")
		}
		if got := eventKinds(listEvents(t, store, id)); !slices.Equal(got, wantKinds) {
			t.Errorf("events for %s = %v, want %v", id, got, wantKinds)
		}
	}
}

func TestConcurrentLastAdminDemotions(t *testing.T) {
	env := openTestEnv(t)
	store := env.store
	mustUpsertRole(t, store, "viewer", "admin", []string{"series:read"})
	adminIDs := []string{"u-admin-1", "u-admin-2"}
	for _, id := range adminIDs {
		mustCreateUser(t, store, CreateUserParams{
			ID: id, Email: id + "@example.test", Role: "admin", Actor: "seeder",
		})
	}

	errs := demoteConcurrently(t.Context(), store, adminIDs)
	successes, lastAdmin, successIndex := countDemotionOutcomes(t, errs)
	if successes != 1 || lastAdmin != 1 {
		t.Errorf("concurrent demotions: successes=%d lastAdmin=%d, want 1 and 1", successes, lastAdmin)
	}
	assertDemotionState(t, store, demotionWants(adminIDs, successIndex))
	assertDemotionEvents(t, store, adminIDs, successIndex)
}
