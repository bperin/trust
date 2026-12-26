package users

import (
	"context"
	"embed"
	"fmt"
	"io/fs"
	"path"
	"sort"
	"strings"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

//go:embed migrations/*.sql
var migrationFiles embed.FS

// MigrationReport lists the embedded migrations MigrateWithReport applied or skipped.
type MigrationReport struct {
	Applied []string
	Skipped []string
}

// Migrate applies each pending embedded migration exactly once, serializing
// concurrent runners with an advisory lock and recording versions in
// trust_auth_migrations. It is safe to call on every startup.
func Migrate(ctx context.Context, pool *pgxpool.Pool) error {
	_, err := MigrateWithReport(ctx, pool)
	return err
}

// MigrateWithReport is Migrate plus the per-migration outcomes for CLI output.
func MigrateWithReport(ctx context.Context, pool *pgxpool.Pool) (MigrationReport, error) {
	report := MigrationReport{Applied: []string{}, Skipped: []string{}}
	err := pgx.BeginFunc(ctx, pool, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtextextended('trust_auth_migrations', 0))`); err != nil {
			return fmt.Errorf("users: lock auth migrations: %w", err)
		}
		if _, err := tx.Exec(ctx, `CREATE TABLE IF NOT EXISTS trust_auth_migrations (
			version    TEXT PRIMARY KEY,
			applied_at TIMESTAMPTZ NOT NULL DEFAULT now()
		)`); err != nil {
			return fmt.Errorf("users: create trust_auth_migrations: %w", err)
		}
		names, err := fs.Glob(migrationFiles, "migrations/*.sql")
		if err != nil {
			return fmt.Errorf("users: list auth migrations: %w", err)
		}
		sort.Strings(names)
		for _, name := range names {
			version := strings.TrimSuffix(path.Base(name), ".sql")
			applied, err := applyMigration(ctx, tx, name, version)
			if err != nil {
				return err
			}
			if applied {
				report.Applied = append(report.Applied, version)
			} else {
				report.Skipped = append(report.Skipped, version)
			}
		}
		return nil
	})
	if err != nil {
		return MigrationReport{}, err
	}
	return report, nil
}

func applyMigration(ctx context.Context, tx pgx.Tx, name, version string) (bool, error) {
	var recorded bool
	err := tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM trust_auth_migrations WHERE version = $1)`, version).Scan(&recorded)
	if err != nil {
		return false, fmt.Errorf("users: check auth migration %s: %w", version, err)
	}
	if recorded {
		return false, nil
	}
	sqlText, err := migrationFiles.ReadFile(name)
	if err != nil {
		return false, fmt.Errorf("users: read auth migration %s: %w", version, err)
	}
	if _, err := tx.Exec(ctx, string(sqlText)); err != nil {
		return false, fmt.Errorf("users: apply auth migration %s: %w", version, err)
	}
	if _, err := tx.Exec(ctx, `INSERT INTO trust_auth_migrations (version) VALUES ($1)`, version); err != nil {
		return false, fmt.Errorf("users: record auth migration %s: %w", version, err)
	}
	return true, nil
}
