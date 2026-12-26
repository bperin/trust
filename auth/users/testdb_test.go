package users

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
)

const (
	testAdminDSN = "postgres://brian@127.0.0.1:5432/postgres?sslmode=disable"
	testDSN      = "postgres://brian@127.0.0.1:5432/trust_auth_test?sslmode=disable"
	testDBName   = "trust_auth_test"
)

type testEnv struct {
	store *Store
	pool  *pgxpool.Pool
}

func openTestEnv(t *testing.T) *testEnv {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
	defer cancel()
	admin, err := pgx.Connect(ctx, testAdminDSN)
	if err != nil {
		t.Fatalf("connect admin database: %v", err)
	}
	if err := dropTestDatabase(ctx, admin); err != nil {
		t.Fatalf("drop test database: %v", err)
	}
	if err := admin.Close(ctx); err != nil {
		t.Fatalf("close admin connection: %v", err)
	}
	if err := ensureTestDatabase(t.Context(), testDSN); err != nil {
		t.Fatalf("ensureTestDatabase: %v", err)
	}
	pool, err := openTestPool(t.Context(), testDSN)
	if err != nil {
		t.Fatalf("openTestPool: %v", err)
	}
	if err := Migrate(t.Context(), pool); err != nil {
		pool.Close()
		t.Fatalf("Migrate: %v", err)
	}
	t.Cleanup(func() {
		pool.Close()
		cleanupTestDatabase(t)
	})
	return &testEnv{store: NewStore(pool), pool: pool}
}

func ensureTestDatabase(ctx context.Context, dsn string) error {
	cfg, err := pgx.ParseConfig(dsn)
	if err != nil {
		return fmt.Errorf("parse dsn: %w", err)
	}
	target := cfg.Database
	if target == "" {
		return errors.New("dsn names no database")
	}
	cfg.Database = "postgres"
	conn, err := pgx.ConnectConfig(ctx, cfg)
	if err != nil {
		return fmt.Errorf("connect maintenance database: %w", err)
	}
	exists, checkErr := testDatabaseExists(ctx, conn, target)
	var createErr error
	if checkErr == nil && !exists {
		createErr = createTestDatabase(ctx, conn, target)
	}
	closeErr := conn.Close(ctx)
	if err := errors.Join(checkErr, createErr, closeErr); err != nil {
		return fmt.Errorf("ensure database %q: %w", target, err)
	}
	return nil
}

func testDatabaseExists(ctx context.Context, conn *pgx.Conn, name string) (bool, error) {
	var exists bool
	err := conn.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM pg_database WHERE datname = $1)`, name).Scan(&exists)
	if err != nil {
		return false, fmt.Errorf("check database %q: %w", name, err)
	}
	return exists, nil
}

func createTestDatabase(ctx context.Context, conn *pgx.Conn, name string) error {
	_, err := conn.Exec(ctx, "CREATE DATABASE "+pgx.Identifier{name}.Sanitize())
	var pgErr *pgconn.PgError
	if errors.As(err, &pgErr) && pgErr.Code == "42P04" {
		// Another process created the database between the check and create.
		return nil
	}
	if err != nil {
		return fmt.Errorf("create database %q: %w", name, err)
	}
	return nil
}

func openTestPool(ctx context.Context, dsn string) (*pgxpool.Pool, error) {
	pool, err := pgxpool.New(ctx, dsn)
	if err != nil {
		return nil, fmt.Errorf("open pool: %w", err)
	}
	if err := pool.Ping(ctx); err != nil {
		pool.Close()
		return nil, fmt.Errorf("ping: %w", err)
	}
	return pool, nil
}

func dropTestDatabase(ctx context.Context, conn *pgx.Conn) error {
	_, err := conn.Exec(ctx, "DROP DATABASE IF EXISTS "+pgx.Identifier{testDBName}.Sanitize()+" WITH (FORCE)")
	return err
}

func cleanupTestDatabase(t *testing.T) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.WithoutCancel(t.Context()), 15*time.Second)
	defer cancel()
	admin, err := pgx.Connect(ctx, testAdminDSN)
	if err != nil {
		t.Logf("cleanup: connect admin: %v", err)
		return
	}
	dropErr := dropTestDatabase(ctx, admin)
	closeErr := admin.Close(ctx)
	if dropErr != nil || closeErr != nil {
		t.Logf("cleanup: drop test database: %v; close admin: %v", dropErr, closeErr)
	}
}

func mustUpsertRole(t *testing.T, store *Store, name, admin string, capabilities []string) Role {
	t.Helper()
	role, err := store.UpsertRole(t.Context(), Role{Name: name, Admin: admin, Capabilities: capabilities})
	if err != nil {
		t.Fatalf("UpsertRole(%q, admin %q): %v", name, admin, err)
	}
	return role
}

func mustCreateUser(t *testing.T, store *Store, params CreateUserParams) User {
	t.Helper()
	user, err := store.CreateUser(t.Context(), params)
	if err != nil {
		t.Fatalf("CreateUser(%q): %v", params.Email, err)
	}
	return user
}

func listEvents(t *testing.T, store *Store, userID string) []UserEvent {
	t.Helper()
	events, err := store.ListEventsByUser(t.Context(), userID)
	if err != nil {
		t.Fatalf("ListEventsByUser(%q): %v", userID, err)
	}
	return events
}

func listUserIDs(t *testing.T, store *Store) []string {
	t.Helper()
	users, err := store.ListUsers(t.Context())
	if err != nil {
		t.Fatalf("ListUsers: %v", err)
	}
	ids := make([]string, 0, len(users))
	for _, user := range users {
		ids = append(ids, user.ID)
	}
	return ids
}

func eventKinds(events []UserEvent) []string {
	kinds := make([]string, 0, len(events))
	for _, event := range events {
		kinds = append(kinds, event.Kind)
	}
	return kinds
}

type roleShape struct {
	Name         string
	Admin        string
	Capabilities string
}

func shapesOf(roles []Role) []roleShape {
	shapes := make([]roleShape, 0, len(roles))
	for _, role := range roles {
		shapes = append(shapes, roleShape{
			Name:         role.Name,
			Admin:        role.Admin,
			Capabilities: strings.Join(role.Capabilities, ","),
		})
	}
	return shapes
}

func roleShapes(t *testing.T, store *Store) []roleShape {
	t.Helper()
	roles, err := store.ListRoles(t.Context())
	if err != nil {
		t.Fatalf("ListRoles: %v", err)
	}
	return shapesOf(roles)
}

func activeRootUsers(t *testing.T, store *Store, roleName string) int {
	t.Helper()
	users, err := store.ListUsers(t.Context())
	if err != nil {
		t.Fatalf("ListUsers: %v", err)
	}
	count := 0
	for _, user := range users {
		if user.Role == roleName && user.Status == string(StatusActive) {
			count++
		}
	}
	return count
}
