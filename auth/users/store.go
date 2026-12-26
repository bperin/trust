package users

import (
	"context"
	"errors"
	"fmt"
	"slices"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
)

// Store is the Postgres-backed users, roles, and audit domain.
type Store struct {
	pool *pgxpool.Pool
	q    *Queries
}

// NewStore returns a Store backed by pool.
func NewStore(pool *pgxpool.Pool) *Store {
	return &Store{pool: pool, q: New(pool)}
}

// CreateUserParams describes an account to create; an empty ID generates a UUID.
type CreateUserParams struct {
	ID           string
	Email        string
	DisplayName  string
	PasswordHash string
	Role         string
	Bootstrap    bool
	Actor        string
}

// ListUsers returns every user ordered by email, then id.
func (s *Store) ListUsers(ctx context.Context) ([]User, error) {
	users, err := s.q.ListUsers(ctx)
	if err != nil {
		return nil, fmt.Errorf("users: list users: %w", err)
	}
	return users, nil
}

// GetUser returns the user with the given id or ErrUserNotFound.
func (s *Store) GetUser(ctx context.Context, id string) (User, error) {
	user, err := s.q.GetUser(ctx, id)
	if errors.Is(err, pgx.ErrNoRows) {
		return User{}, ErrUserNotFound
	}
	if err != nil {
		return User{}, fmt.Errorf("users: get user %q: %w", id, err)
	}
	return user, nil
}

// GetUserByEmail returns the user with the normalized email or ErrUserNotFound.
func (s *Store) GetUserByEmail(ctx context.Context, email string) (User, error) {
	user, err := s.q.GetUserByEmail(ctx, normalizeEmail(email))
	if errors.Is(err, pgx.ErrNoRows) {
		return User{}, ErrUserNotFound
	}
	if err != nil {
		return User{}, fmt.Errorf("users: get user by email: %w", err)
	}
	return user, nil
}

// RenounceRole locks the caller's own account (OpenZeppelin renounceRole):
// status becomes disabled, auth_version bumps, and user.role_renounced is
// audited. The last active root admin cannot renounce (ErrLastAdmin).
func (s *Store) RenounceRole(ctx context.Context, id string) error {
	return pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		q := s.q.WithTx(tx)
		user, roles, err := lockAdminState(ctx, q, id)
		if err != nil {
			return err
		}
		if err := guardLastAdmin(ctx, q, user, roles, user.Role, StatusDisabled); err != nil {
			return err
		}
		updated, err := q.UpdateUserStatus(ctx, UpdateUserStatusParams{ID: id, Status: string(StatusDisabled)})
		if err != nil {
			return userWriteError("renounce role", err)
		}
		detail := map[string]any{"from": user.Status, "to": string(StatusDisabled), "role": updated.Role}
		return recordEvent(ctx, q, EventRenounced, id, id, detail)
	})
}

// markBootstrapRoot sets the deployer flag on id. The deployer boot path in
// BootBootstrapAdmin is the only caller, and the admin API never exposes the
// flag for writing. BootstrapAdmin's legacy repair may clear the flag when the
// requested final root admin owns the armed account; nothing re-arms it.
func (s *Store) markBootstrapRoot(ctx context.Context, id string) (User, error) {
	updated, err := s.q.SetUserBootstrap(ctx, SetUserBootstrapParams{ID: id, Bootstrap: true})
	if errors.Is(err, pgx.ErrNoRows) {
		return User{}, ErrUserNotFound
	}
	if err != nil {
		return User{}, fmt.Errorf("users: mark bootstrap flag for %q: %w", id, err)
	}
	return updated, nil
}

// userWriteError maps email and role constraint violations onto domain sentinels.
func userWriteError(op string, err error) error {
	var pgErr *pgconn.PgError
	if errors.As(err, &pgErr) {
		if pgErr.Code == "23505" && pgErr.ConstraintName == "users_email_key" {
			return ErrEmailTaken
		}
		if pgErr.Code == "23503" && pgErr.ConstraintName == "users_role_fkey" {
			return ErrRoleNotFound
		}
	}
	return fmt.Errorf("users: %s: %w", op, err)
}

func lockUser(ctx context.Context, q *Queries, id string) (User, error) {
	user, err := q.GetUserForUpdate(ctx, id)
	if errors.Is(err, pgx.ErrNoRows) {
		return User{}, ErrUserNotFound
	}
	if err != nil {
		return User{}, fmt.Errorf("users: lock user %q: %w", id, err)
	}
	return user, nil
}

// lockRoleRows takes the role-tree advisory lock and then locks every role row.
func lockRoleRows(ctx context.Context, q *Queries) ([]Role, error) {
	if err := q.LockRoleTree(ctx); err != nil {
		return nil, fmt.Errorf("users: lock role tree: %w", err)
	}
	roles, err := q.LockRoles(ctx)
	if err != nil {
		return nil, fmt.Errorf("users: lock roles: %w", err)
	}
	return roles, nil
}

// lockAdminState serializes role-tree and admin transitions before reading the target user.
func lockAdminState(ctx context.Context, q *Queries, id string) (User, []Role, error) {
	roles, err := lockRoleRows(ctx, q)
	if err != nil {
		return User{}, nil, err
	}
	user, err := lockUser(ctx, q, id)
	if err != nil {
		return User{}, nil, err
	}
	return user, roles, nil
}

// guardLastAdmin rejects removing the last active holder of a root role.
func guardLastAdmin(ctx context.Context, q *Queries, user User, roles []Role, nextRole string, nextStatus Status) error {
	roots := rootRoleNames(roles)
	if Status(user.Status) != StatusActive || !slices.Contains(roots, user.Role) {
		return nil
	}
	if nextStatus == StatusActive && slices.Contains(roots, nextRole) {
		return nil
	}
	active, err := q.CountActiveRootUsers(ctx, roots)
	if err != nil {
		return fmt.Errorf("users: count active root users: %w", err)
	}
	if active <= 1 {
		return ErrLastAdmin
	}
	return nil
}

func recordEvent(ctx context.Context, q *Queries, kind EventKind, actor, userID string, detail map[string]any) error {
	raw, err := encodeDetail(detail)
	if err != nil {
		return err
	}
	_, err = q.AppendUserEvent(ctx, AppendUserEventParams{
		UserID: userID,
		Kind:   string(kind),
		Actor:  actor,
		Detail: raw,
	})
	if err != nil {
		return fmt.Errorf("users: append %s event: %w", kind, err)
	}
	return nil
}
