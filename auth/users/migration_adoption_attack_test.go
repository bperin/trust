package users

import (
	"context"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

const adoptionDBName = "trust_auth_adopt_test"

const adoptionDSN = "postgres://brian@127.0.0.1:5432/trust_auth_adopt_test?sslmode=disable"

// openAdoptionDB creates a scratch database, runs seed against it, and drops it
// on cleanup. Migration-adoption tests need a database that has NOT been
// migrated by openTestEnv's trust ledger.
func openAdoptionDB(t *testing.T, seed func(context.Context, *pgxpool.Pool)) *pgxpool.Pool {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
	defer cancel()
	admin, err := pgx.Connect(ctx, testAdminDSN)
	if err != nil {
		t.Fatalf("connect admin database: %v", err)
	}
	if _, err := admin.Exec(ctx, "DROP DATABASE IF EXISTS "+pgx.Identifier{adoptionDBName}.Sanitize()+" WITH (FORCE)"); err != nil {
		_ = admin.Close(ctx)
		t.Fatalf("drop adoption database: %v", err)
	}
	if _, err := admin.Exec(ctx, "CREATE DATABASE "+pgx.Identifier{adoptionDBName}.Sanitize()); err != nil {
		_ = admin.Close(ctx)
		t.Fatalf("create adoption database: %v", err)
	}
	if err := admin.Close(ctx); err != nil {
		t.Fatalf("close admin connection: %v", err)
	}
	pool, err := openTestPool(t.Context(), adoptionDSN)
	if err != nil {
		t.Fatalf("open adoption pool: %v", err)
	}
	t.Cleanup(func() {
		pool.Close()
		cleanupAdoptionDB(t)
	})
	if seed != nil {
		seed(t.Context(), pool)
	}
	return pool
}

func cleanupAdoptionDB(t *testing.T) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.WithoutCancel(t.Context()), 15*time.Second)
	defer cancel()
	admin, err := pgx.Connect(ctx, testAdminDSN)
	if err != nil {
		t.Logf("cleanup: connect admin: %v", err)
		return
	}
	_, dropErr := admin.Exec(ctx, "DROP DATABASE IF EXISTS "+pgx.Identifier{adoptionDBName}.Sanitize()+" WITH (FORCE)")
	closeErr := admin.Close(ctx)
	if dropErr != nil || closeErr != nil {
		t.Logf("cleanup: drop adoption database: %v; close admin: %v", dropErr, closeErr)
	}
}

// legacyRetardAuthDDL is the schema retard's old internal/users package created
// (its migrations 002_users + 003_users_bootstrap), including the old
// pre-003 shape where bootstrap does not exist yet and users:write is still a
// capability. The old ledger ("schema_migrations") is separate from trust's
// "trust_auth_migrations" ledger.
const legacyRetardAuthDDL = `
CREATE TABLE roles (
    name         TEXT PRIMARY KEY,
    admin        TEXT NOT NULL DEFAULT '',
    capabilities TEXT[] NOT NULL DEFAULT '{}',
    created_at   TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at   TIMESTAMPTZ NOT NULL DEFAULT now(),
    CHECK (admin <> name)
);
CREATE TABLE users (
    id            TEXT PRIMARY KEY,
    email         TEXT NOT NULL UNIQUE,
    display_name  TEXT NOT NULL DEFAULT '',
    password_hash TEXT NOT NULL DEFAULT '',
    role          TEXT NOT NULL REFERENCES roles (name),
    auth_version  INTEGER NOT NULL DEFAULT 1,
    status        TEXT NOT NULL DEFAULT 'active',
    created_at    TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at    TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE TABLE user_events (
    id         BIGSERIAL PRIMARY KEY,
    user_id    TEXT NOT NULL,
    kind       TEXT NOT NULL,
    actor      TEXT NOT NULL DEFAULT '',
    detail     JSONB NOT NULL DEFAULT '{}'::jsonb,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE TABLE schema_migrations (
    version    TEXT PRIMARY KEY,
    applied_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX users_role_idx ON users (role);
CREATE INDEX user_events_user_id_id_idx ON user_events (user_id, id);
INSERT INTO schema_migrations (version) VALUES ('002_users');
`

// seedLegacyRetardAfter003 is the state of an existing retard database that had
// already applied old 002_users + 003_users_bootstrap: one root role, one
// legacy role, one root user, bootstrap column present, ledger rows for old
// versions only.
func seedLegacyRetardAfter003(ctx context.Context, pool *pgxpool.Pool) {
	mustSeedRaw(ctx, pool, legacyRetardAuthDDL)
	mustSeedRaw(ctx, pool, `ALTER TABLE users ADD COLUMN bootstrap BOOLEAN NOT NULL DEFAULT FALSE`)
	mustSeedRaw(ctx, pool, `INSERT INTO roles (name, admin, capabilities) VALUES
		('admin', '', ARRAY['correlations:read','search:read','series:read','users:read','writer:write']),
		('legacy-ops', 'admin', ARRAY['series:read'])`)
	mustSeedRaw(ctx, pool, `INSERT INTO users (id, email, role, bootstrap) VALUES
		('legacy-root', 'legacy-root@example.test', 'admin', TRUE),
		('legacy-ops-user', 'legacy-ops@example.test', 'legacy-ops', FALSE)`)
	mustSeedRaw(ctx, pool, `INSERT INTO schema_migrations (version) VALUES ('003_users_bootstrap')`)
	mustSeedRaw(ctx, pool, `INSERT INTO user_events (user_id, kind, actor) VALUES ('legacy-root', 'user.created', 'bootstrap')`)
}

// seedLegacyRetardBefore003 is an older retard database: no bootstrap column,
// and both the root role and a custom role still carry users:write.
func seedLegacyRetardBefore003(ctx context.Context, pool *pgxpool.Pool) {
	mustSeedRaw(ctx, pool, legacyRetardAuthDDL)
	mustSeedRaw(ctx, pool, `INSERT INTO roles (name, admin, capabilities) VALUES
		('admin', '', ARRAY['correlations:read','search:read','series:read','users:read','writer:write','users:write']),
		('legacy-ops', 'admin', ARRAY['users:write','series:read','users:write'])`)
	mustSeedRaw(ctx, pool, `INSERT INTO users (id, email, role) VALUES
		('legacy-root', 'legacy-root@example.test', 'admin')`)
}

// seedStrippedRoot is a legacy database whose operator had narrowed the root
// role to series:read (plus a custom scope) before the move to trust.
func seedStrippedRoot(ctx context.Context, pool *pgxpool.Pool) {
	mustSeedRaw(ctx, pool, legacyRetardAuthDDL)
	mustSeedRaw(ctx, pool, `ALTER TABLE users ADD COLUMN bootstrap BOOLEAN NOT NULL DEFAULT FALSE`)
	mustSeedRaw(ctx, pool, `INSERT INTO schema_migrations (version) VALUES ('003_users_bootstrap')`)
	mustSeedRaw(ctx, pool, `INSERT INTO roles (name, admin, capabilities) VALUES
		('admin', '', ARRAY['series:read','custom:thing']),
		('legacy-ops', 'admin', ARRAY['legacy:scope'])`)
}

// mustSeedRaw runs seed SQL that has no test.T (seed callbacks run outside the
// helper that owns t), panicking with the error so the failure is loud.
func mustSeedRaw(ctx context.Context, pool *pgxpool.Pool, sql string) {
	if _, err := pool.Exec(ctx, sql); err != nil {
		panic("adoption seed: " + err.Error())
	}
}

// TestMigrateAdoptsLegacyRetardAuthLedger verifies the old-retard -> trust
// move: a database with old 002/003 tables and old schema_migrations rows has
// no trust ledger yet, so Migrate applies 001_users and 002_users_bootstrap
// once without dropping users, roles, events, or the bootstrap column.
func TestMigrateAdoptsLegacyRetardAuthLedger(t *testing.T) {
	pool := openAdoptionDB(t, seedLegacyRetardAfter003)
	ctx := t.Context()

	report, err := MigrateWithReport(ctx, pool)
	if err != nil {
		t.Fatalf("MigrateWithReport on legacy retard DB: %v", err)
	}
	wantApplied := []string{"001_users", "002_users_bootstrap"}
	if !slices.Equal(report.Applied, wantApplied) {
		t.Errorf("applied = %v, want %v", report.Applied, wantApplied)
	}
	if len(report.Skipped) != 0 {
		t.Errorf("skipped = %v, want none on first trust migrate", report.Skipped)
	}

	store := NewStore(pool)
	admin, err := store.GetRole(ctx, "admin")
	if err != nil {
		t.Fatalf("GetRole(admin): %v", err)
	}
	wantAdminCaps := []string{"correlations:read", "search:read", "series:read", "users:read", "writer:write"}
	if !slices.Equal(admin.Capabilities, wantAdminCaps) {
		t.Errorf("admin capabilities after adoption = %v, want preserved %v", admin.Capabilities, wantAdminCaps)
	}
	legacyRoot, err := store.GetUser(ctx, "legacy-root")
	if err != nil {
		t.Fatalf("legacy root user lost by adoption: %v", err)
	}
	if legacyRoot.Email != "legacy-root@example.test" || !legacyRoot.Bootstrap || legacyRoot.Role != "admin" {
		t.Errorf("legacy root after adoption = %+v, want preserved active bootstrap admin", legacyRoot)
	}
	if _, err := store.GetUser(ctx, "legacy-ops-user"); err != nil {
		t.Errorf("legacy non-root user lost by adoption: %v", err)
	}
	events := listEvents(t, store, "legacy-root")
	if len(events) == 0 || events[0].Kind != "user.created" {
		t.Errorf("legacy audit events after adoption = %v, want preserved user.created", events)
	}

	second, err := MigrateWithReport(ctx, pool)
	if err != nil {
		t.Fatalf("second MigrateWithReport: %v", err)
	}
	if len(second.Applied) != 0 || !slices.Equal(second.Skipped, wantApplied) {
		t.Errorf("second migrate applied=%v skipped=%v, want applied=[] skipped=%v", second.Applied, second.Skipped, wantApplied)
	}

	auth, err := NewAuth(ctx, store, testAuthConfig())
	if err != nil {
		t.Fatalf("NewAuth after adoption: %v", err)
	}
	if !auth.CanManage("admin", "legacy-ops") {
		t.Error("adopted tree: root cannot manage legacy-ops")
	}
	if auth.CanManage("legacy-ops", "legacy-ops") {
		t.Error("adopted tree: legacy-ops manages itself")
	}
}

// TestMigrateStripsLegacyUsersWriteOnAdoption verifies the capability-removal
// migration on an old pre-003 shape: users:write is removed from every role,
// bootstrap is added, duplicates inside a capability array are left as stored
// (only users:write is array_remove'd), and the DB becomes usable by NewAuth.
func TestMigrateStripsLegacyUsersWriteOnAdoption(t *testing.T) {
	pool := openAdoptionDB(t, seedLegacyRetardBefore003)
	ctx := t.Context()

	report, err := MigrateWithReport(ctx, pool)
	if err != nil {
		t.Fatalf("MigrateWithReport on pre-003 retard DB: %v", err)
	}
	if !slices.Equal(report.Applied, []string{"001_users", "002_users_bootstrap"}) {
		t.Errorf("applied = %v, want both trust migrations", report.Applied)
	}

	store := NewStore(pool)
	admin, err := store.GetRole(ctx, "admin")
	if err != nil {
		t.Fatalf("GetRole(admin): %v", err)
	}
	if slices.Contains(admin.Capabilities, "users:write") {
		t.Errorf("admin still carries users:write after adoption: %v", admin.Capabilities)
	}
	if !slices.Contains(admin.Capabilities, "users:read") || !slices.Contains(admin.Capabilities, "writer:write") {
		t.Errorf("adoption dropped unrelated root capabilities: %v", admin.Capabilities)
	}
	legacyOps, err := store.GetRole(ctx, "legacy-ops")
	if err != nil {
		t.Fatalf("GetRole(legacy-ops): %v", err)
	}
	if slices.Contains(legacyOps.Capabilities, "users:write") {
		t.Errorf("legacy-ops still carries users:write after adoption: %v", legacyOps.Capabilities)
	}
	if !slices.Contains(legacyOps.Capabilities, "series:read") {
		t.Errorf("legacy-ops lost series:read during adoption: %v", legacyOps.Capabilities)
	}

	legacyRoot, err := store.GetUser(ctx, "legacy-root")
	if err != nil {
		t.Fatalf("legacy root user after adoption: %v", err)
	}
	if legacyRoot.Bootstrap {
		t.Error("adoption set bootstrap=true on a pre-existing root account, want the default false (no silent re-arm)")
	}
	auth, err := NewAuth(ctx, store, testAuthConfig())
	if err != nil {
		t.Fatalf("NewAuth after adoption: %v", err)
	}
	if auth.AllowsRoles([]string{"legacy-ops"}, "users:write") {
		t.Error("live tree still grants legacy-ops users:write after migration")
	}
}

// TestMigratePreservesExistingRootCapabilities pins that adopting a DB whose
// root role was already narrowed does not reset it to the 001 default grant
// (001 only inserts admin ON CONFLICT DO NOTHING). An operator who stripped
// root capabilities keeps them stripped.
func TestMigratePreservesExistingRootCapabilities(t *testing.T) {
	pool := openAdoptionDB(t, seedStrippedRoot)
	ctx := t.Context()
	if _, err := MigrateWithReport(ctx, pool); err != nil {
		t.Fatalf("MigrateWithReport: %v", err)
	}
	store := NewStore(pool)
	admin, err := store.GetRole(ctx, "admin")
	if err != nil {
		t.Fatalf("GetRole(admin): %v", err)
	}
	want := []string{"series:read", "custom:thing"}
	if !slices.Equal(admin.Capabilities, want) {
		t.Errorf("stripped root capabilities after adoption = %v, want unchanged %v", admin.Capabilities, want)
	}
	auth, err := NewAuth(ctx, store, testAuthConfig())
	if err != nil {
		t.Fatalf("NewAuth: %v", err)
	}
	if !auth.AllowsRoles([]string{"admin"}, "series:read") {
		t.Error("live tree lost preserved series:read")
	}
	if auth.AllowsRoles([]string{"admin"}, "users:read") {
		t.Error("migration silently restored users:read on the stripped root")
	}
}

// TestConcurrentMigrateAppliesEachMigrationOnce runs MigrateWithReport from
// several connections at once on a fresh DB: the advisory lock must serialize
// them so each embedded migration is applied exactly once and every runner
// succeeds.
func TestConcurrentMigrateAppliesEachMigrationOnce(t *testing.T) {
	pool := openAdoptionDB(t, nil)
	ctx := t.Context()
	const runners = 6

	type outcome struct {
		report MigrationReport
		err    error
	}
	results := make(chan outcome, runners)
	start := make(chan struct{})
	var wg sync.WaitGroup
	for i := 0; i < runners; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			report, err := MigrateWithReport(ctx, pool)
			results <- outcome{report: report, err: err}
		}()
	}
	close(start)
	wg.Wait()
	close(results)

	appliedTotal := 0
	for res := range results {
		if res.err != nil {
			t.Errorf("concurrent MigrateWithReport: %v", res.err)
			continue
		}
		appliedTotal += len(res.report.Applied)
		if len(res.report.Applied) > 0 && len(res.report.Applied) != 2 {
			t.Errorf("partial concurrent migrate applied %v, want all-or-nothing", res.report.Applied)
		}
	}
	if appliedTotal != 2 {
		t.Errorf("total applied across %d concurrent MigrateWithReport = %d, want exactly 2", runners, appliedTotal)
	}
	var ledger int
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM trust_auth_migrations`).Scan(&ledger); err != nil {
		t.Fatalf("count trust_auth_migrations: %v", err)
	}
	if ledger != 2 {
		t.Errorf("trust_auth_migrations rows = %d, want 2", ledger)
	}
	var versions []string
	rows, err := pool.Query(ctx, `SELECT version FROM trust_auth_migrations ORDER BY version`)
	if err != nil {
		t.Fatalf("read trust_auth_migrations: %v", err)
	}
	defer rows.Close()
	for rows.Next() {
		var version string
		if err := rows.Scan(&version); err != nil {
			t.Fatalf("scan version: %v", err)
		}
		versions = append(versions, version)
	}
	if err := rows.Err(); err != nil {
		t.Fatalf("iterate versions: %v", err)
	}
	if !slices.Equal(versions, []string{"001_users", "002_users_bootstrap"}) {
		t.Errorf("ledger versions = %v, want both migrations once", versions)
	}
	if _, err := NewAuth(ctx, NewStore(pool), testAuthConfig()); err != nil {
		t.Fatalf("NewAuth after concurrent migration: %v", err)
	}
}

// TestMigrateResumesFromItsOwnLedger deletes the 002 ledger row and checks
// Migrate re-applies only 002 (skips 001) and that the re-application is still
// idempotent.
func TestMigrateResumesFromItsOwnLedger(t *testing.T) {
	pool := openAdoptionDB(t, nil)
	ctx := t.Context()
	if _, err := MigrateWithReport(ctx, pool); err != nil {
		t.Fatalf("first MigrateWithReport: %v", err)
	}
	if _, err := pool.Exec(ctx, `DELETE FROM trust_auth_migrations WHERE version = '002_users_bootstrap'`); err != nil {
		t.Fatalf("delete 002 ledger row: %v", err)
	}
	report, err := MigrateWithReport(ctx, pool)
	if err != nil {
		t.Fatalf("resumed MigrateWithReport: %v", err)
	}
	if !slices.Equal(report.Applied, []string{"002_users_bootstrap"}) {
		t.Errorf("applied after ledger rollback = %v, want only 002_users_bootstrap", report.Applied)
	}
	if !slices.Equal(report.Skipped, []string{"001_users"}) {
		t.Errorf("skipped after ledger rollback = %v, want only 001_users", report.Skipped)
	}
	third, err := MigrateWithReport(ctx, pool)
	if err != nil {
		t.Fatalf("third MigrateWithReport: %v", err)
	}
	if len(third.Applied) != 0 {
		t.Errorf("third migrate applied = %v, want none", third.Applied)
	}
}
