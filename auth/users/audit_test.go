package users

import (
	"context"
	"encoding/json/v2"
	"errors"
	"slices"
	"testing"
)

func canonicalJSON(t *testing.T, raw []byte) string {
	t.Helper()
	var value any
	if err := json.Unmarshal(raw, &value); err != nil {
		t.Fatalf("unmarshal JSON %q: %v", raw, err)
	}
	out, err := json.Marshal(value, json.Deterministic(true))
	if err != nil {
		t.Fatalf("marshal JSON %q: %v", raw, err)
	}
	return string(out)
}

func assertEvent(t *testing.T, event UserEvent, wantKind EventKind, wantActor, wantDetail string) {
	t.Helper()
	if event.Kind != string(wantKind) {
		t.Errorf("event kind = %q, want %q", event.Kind, wantKind)
	}
	if event.Actor != wantActor {
		t.Errorf("event actor = %q, want %q", event.Actor, wantActor)
	}
	if got := canonicalJSON(t, event.Detail); got != wantDetail {
		t.Errorf("event detail = %s, want %s", got, wantDetail)
	}
}

type auditStep struct {
	name        string
	apply       func() (User, error)
	wantVersion int32
	wantRole    string
	wantStatus  string
	wantHash    string
	wantDisplay string
	wantKind    EventKind
	wantDetail  string
}

func auditSteps(store *Store, ctx context.Context) []auditStep {
	return []auditStep{
		{
			name: "password change", wantVersion: 2, wantRole: "viewer", wantStatus: "active",
			wantHash: "hash-2", wantDisplay: "Ada", wantKind: EventPasswordChanged,
			wantDetail: `{"authVersion":2}`,
			apply: func() (User, error) {
				return store.UpdateUserPassword(ctx, "u-ada", "hash-2", "operator")
			},
		},
		{
			name: "role change", wantVersion: 3, wantRole: "editor", wantStatus: "active",
			wantHash: "hash-2", wantDisplay: "Ada", wantKind: EventRoleChanged,
			wantDetail: `{"from":"viewer","to":"editor"}`,
			apply: func() (User, error) {
				return store.UpdateUserRole(ctx, "u-ada", "editor", "operator")
			},
		},
		{
			name: "deactivation", wantVersion: 4, wantRole: "editor", wantStatus: "disabled",
			wantHash: "hash-2", wantDisplay: "Ada", wantKind: EventStatusChanged,
			wantDetail: `{"from":"active","to":"disabled"}`,
			apply: func() (User, error) {
				return store.UpdateUserStatus(ctx, "u-ada", StatusDisabled, "operator")
			},
		},
		{
			name: "display name change", wantVersion: 4, wantRole: "editor", wantStatus: "disabled",
			wantHash: "hash-2", wantDisplay: "Ada Lovelace", wantKind: EventDisplayNameChanged,
			wantDetail: `{"from":"Ada","to":"Ada Lovelace"}`,
			apply: func() (User, error) {
				return store.UpdateUserDisplayName(ctx, "u-ada", "Ada Lovelace", "operator")
			},
		},
		{
			name: "reactivation", wantVersion: 5, wantRole: "editor", wantStatus: "active",
			wantHash: "hash-2", wantDisplay: "Ada Lovelace", wantKind: EventStatusChanged,
			wantDetail: `{"from":"disabled","to":"active"}`,
			apply: func() (User, error) {
				return store.UpdateUserStatus(ctx, "u-ada", StatusActive, "operator")
			},
		},
		{
			name: "role change back", wantVersion: 6, wantRole: "viewer", wantStatus: "active",
			wantHash: "hash-2", wantDisplay: "Ada Lovelace", wantKind: EventRoleChanged,
			wantDetail: `{"from":"editor","to":"viewer"}`,
			apply: func() (User, error) {
				return store.UpdateUserRole(ctx, "u-ada", "viewer", "operator")
			},
		},
	}
}

func assertAuditStep(t *testing.T, store *Store, step auditStep, index int) {
	t.Helper()
	updated, err := step.apply()
	if err != nil {
		t.Fatalf("%s: %v", step.name, err)
	}
	want := userView{
		ID: "u-ada", Email: "ada@example.test", DisplayName: step.wantDisplay,
		PasswordHash: step.wantHash, Role: step.wantRole, Status: step.wantStatus,
		AuthVersion: step.wantVersion,
	}
	if got := viewOf(updated); got != want {
		t.Errorf("%s returned %+v, want %+v", step.name, got, want)
	}
	fresh, err := store.GetUser(t.Context(), "u-ada")
	if err != nil {
		t.Fatalf("GetUser after %s: %v", step.name, err)
	}
	if got := viewOf(fresh); got != want {
		t.Errorf("stored user after %s = %+v, want %+v", step.name, got, want)
	}
	events := listEvents(t, store, "u-ada")
	if len(events) != index+2 {
		t.Fatalf("events after %s = %d, want %d", step.name, len(events), index+2)
	}
	assertEvent(t, events[len(events)-1], step.wantKind, "operator", step.wantDetail)
}

func TestUserMutationsAuditAndAuthVersion(t *testing.T) {
	env := openTestEnv(t)
	store := env.store
	mustUpsertRole(t, store, "viewer", "admin", []string{"series:read"})
	mustUpsertRole(t, store, "editor", "admin", []string{"series:read", "writer:write"})
	mustCreateUser(t, store, CreateUserParams{
		ID: "u-ada", Email: "ada@example.test", DisplayName: "Ada",
		PasswordHash: "hash-1", Role: "viewer", Actor: "seeder",
	})

	created := listEvents(t, store, "u-ada")
	if len(created) != 1 {
		t.Fatalf("events after create = %d, want 1", len(created))
	}
	assertEvent(t, created[0], EventCreated, "seeder", `{"email":"ada@example.test","role":"viewer"}`)

	for i, step := range auditSteps(store, t.Context()) {
		t.Run(step.name, func(t *testing.T) {
			assertAuditStep(t, store, step, i)
		})
	}
}

func TestDeleteUserAudit(t *testing.T) {
	env := openTestEnv(t)
	store := env.store
	ctx := t.Context()
	mustUpsertRole(t, store, "viewer", "admin", nil)
	mustCreateUser(t, store, CreateUserParams{
		ID: "u-del", Email: "del@example.test", Role: "viewer", Actor: "seeder",
	})
	if err := store.DeleteUser(ctx, "u-del", "operator"); err != nil {
		t.Fatalf("DeleteUser: %v", err)
	}
	if _, err := store.GetUser(ctx, "u-del"); !errors.Is(err, ErrUserNotFound) {
		t.Errorf("GetUser after delete error = %v, want %v", err, ErrUserNotFound)
	}
	if _, err := store.GetUserByEmail(ctx, "del@example.test"); !errors.Is(err, ErrUserNotFound) {
		t.Errorf("GetUserByEmail after delete error = %v, want %v", err, ErrUserNotFound)
	}
	if err := store.DeleteUser(ctx, "u-del", "operator"); !errors.Is(err, ErrUserNotFound) {
		t.Errorf("second DeleteUser error = %v, want %v", err, ErrUserNotFound)
	}
	if got := listUserIDs(t, store); len(got) != 0 {
		t.Errorf("users after delete = %v, want none", got)
	}

	events := listEvents(t, store, "u-del")
	wantKinds := []string{"user.created", "user.deleted"}
	if got := eventKinds(events); !slices.Equal(got, wantKinds) {
		t.Fatalf("audit kinds after delete = %v, want %v", got, wantKinds)
	}
	assertEvent(t, events[1], EventDeleted, "operator", `{"email":"del@example.test","role":"viewer"}`)
}

func TestAppendAndListEvents(t *testing.T) {
	env := openTestEnv(t)
	store := env.store
	ctx := t.Context()
	mustCreateUser(t, store, CreateUserParams{
		ID: "u-ev", Email: "ev@example.test", Role: "admin", Actor: "seeder",
	})

	appended, err := store.AppendEvent(ctx, AppendEventParams{
		UserID: "u-ev", Kind: EventKind("user.locked_out"), Actor: "op-9",
		Detail: []byte(`{"reason":"too many attempts"}`),
	})
	if err != nil {
		t.Fatalf("AppendEvent: %v", err)
	}
	if appended.ID == 0 || appended.CreatedAt.IsZero() {
		t.Errorf("appended event id/created = %d/%v, want non-zero values", appended.ID, appended.CreatedAt)
	}
	if appended.UserID != "u-ev" {
		t.Errorf("appended event user id = %q, want %q", appended.UserID, "u-ev")
	}
	assertEvent(t, appended, EventKind("user.locked_out"), "op-9", `{"reason":"too many attempts"}`)

	defaulted, err := store.AppendEvent(ctx, AppendEventParams{UserID: "u-ev", Kind: EventKind("user.touched")})
	if err != nil {
		t.Fatalf("AppendEvent with empty detail: %v", err)
	}
	assertEvent(t, defaulted, EventKind("user.touched"), "", "{}")

	wantKinds := []string{"user.created", "user.locked_out", "user.touched"}
	if got := eventKinds(listEvents(t, store, "u-ev")); !slices.Equal(got, wantKinds) {
		t.Errorf("event kinds = %v, want %v", got, wantKinds)
	}
	if got := listEvents(t, store, "u-none"); len(got) != 0 {
		t.Errorf("events for unknown user = %d, want 0", len(got))
	}
}

func TestAppendEventRejectsInvalid(t *testing.T) {
	env := openTestEnv(t)
	store := env.store
	mustCreateUser(t, store, CreateUserParams{
		ID: "u-ev", Email: "ev@example.test", Role: "admin", Actor: "seeder",
	})
	invalid := []struct {
		name   string
		params AppendEventParams
	}{
		{"empty user", AppendEventParams{Kind: "user.note"}},
		{"empty kind", AppendEventParams{UserID: "u-ev"}},
		{"invalid detail", AppendEventParams{UserID: "u-ev", Kind: "user.note", Detail: []byte("{not json")}},
	}
	for _, tc := range invalid {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := store.AppendEvent(t.Context(), tc.params); !errors.Is(err, ErrInvalidEvent) {
				t.Errorf("AppendEvent(%+v) error = %v, want %v", tc.params, err, ErrInvalidEvent)
			}
		})
	}
}
