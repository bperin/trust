package users

import (
	"slices"
	"testing"
)

func columnCounts(t *testing.T, env *testEnv) map[string]int {
	t.Helper()
	rows, err := env.pool.Query(t.Context(), `
		SELECT table_name, count(*)
		FROM information_schema.columns
		WHERE table_schema = 'public'
		  AND table_name IN ('users', 'roles', 'user_events')
		GROUP BY table_name`)
	if err != nil {
		t.Fatalf("list users schema columns: %v", err)
	}
	defer rows.Close()
	counts := map[string]int{}
	for rows.Next() {
		var table string
		var count int
		if err := rows.Scan(&table, &count); err != nil {
			t.Fatalf("scan column count: %v", err)
		}
		counts[table] = count
	}
	if err := rows.Err(); err != nil {
		t.Fatalf("iterate column counts: %v", err)
	}
	return counts
}

func assertMigrationRecorded(t *testing.T, env *testEnv, version string) {
	t.Helper()
	var applied int
	err := env.pool.QueryRow(t.Context(), `SELECT count(*) FROM trust_auth_migrations WHERE version = $1`, version).Scan(&applied)
	if err != nil {
		t.Fatalf("query trust_auth_migrations: %v", err)
	}
	if applied != 1 {
		t.Errorf("trust_auth_migrations %s rows = %d, want 1", version, applied)
	}
}

func TestUsersSchemaShape(t *testing.T) {
	env := openTestEnv(t)
	counts := columnCounts(t, env)
	want := map[string]int{"users": 10, "roles": 5, "user_events": 6}
	for table, wantCount := range want {
		got, ok := counts[table]
		if !ok {
			t.Errorf("table %q missing from schema", table)
			continue
		}
		if got != wantCount {
			t.Errorf("%s column count = %d, want %d", table, got, wantCount)
		}
	}
	if counts["users"] > 10 {
		t.Errorf("users column count = %d, want <= 10", counts["users"])
	}
	assertMigrationRecorded(t, env, "001_users")
	assertMigrationRecorded(t, env, "002_users_bootstrap")
}

func TestMigrateSkipsAppliedMigrations(t *testing.T) {
	env := openTestEnv(t)
	report, err := MigrateWithReport(t.Context(), env.pool)
	if err != nil {
		t.Fatalf("second MigrateWithReport: %v", err)
	}
	if len(report.Applied) != 0 {
		t.Errorf("second run applied = %v, want none", report.Applied)
	}
	if want := []string{"001_users", "002_users_bootstrap"}; !slices.Equal(report.Skipped, want) {
		t.Errorf("second run skipped = %v, want %v", report.Skipped, want)
	}
	if err := Migrate(t.Context(), env.pool); err != nil {
		t.Fatalf("second Migrate: %v", err)
	}
}
