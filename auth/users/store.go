package users

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"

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

// CreateUser validates the role, inserts an active account, and audits user.created.
func (s *Store) CreateUser(ctx context.Context, params CreateUserParams) (User, error) {
	email := normalizeEmail(params.Email)
	if email == "" {
		return User{}, ErrInvalidEmail
	}
	id, err := resolveUserID(params.ID)
	if err != nil {
		return User{}, err
	}
	role := strings.TrimSpace(params.Role)
	var created User
	err = pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		q := s.q.WithTx(tx)
		if err := q.LockRoleTree(ctx); err != nil {
			return fmt.Errorf("users: lock role tree: %w", err)
		}
		roles, err := q.LockRoles(ctx)
		if err != nil {
			return fmt.Errorf("users: lock roles: %w", err)
		}
		if !hasRole(roles, role) {
			return ErrRoleNotFound
		}
		created, err = q.InsertUser(ctx, InsertUserParams{
			ID:           id,
			Email:        email,
			DisplayName:  params.DisplayName,
			PasswordHash: params.PasswordHash,
			Role:         role,
			Bootstrap:    params.Bootstrap,
		})
		if err != nil {
			return userWriteError("create user", err)
		}
		if err := recordEvent(ctx, q, EventCreated, params.Actor, id, map[string]any{"email": email, "role": role}); err != nil {
			return err
		}
		return signAwayAfterRootActivation(ctx, q, roles, created)
	})
	if err != nil {
		return User{}, err
	}
	return created, nil
}

// UpdateUserPassword stores a new password hash, bumps auth_version, and audits user.password_changed.
func (s *Store) UpdateUserPassword(ctx context.Context, id, passwordHash, actor string) (User, error) {
	var updated User
	err := pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		q := s.q.WithTx(tx)
		if _, err := lockUser(ctx, q, id); err != nil {
			return err
		}
		var err error
		updated, err = q.UpdateUserPassword(ctx, UpdateUserPasswordParams{ID: id, PasswordHash: passwordHash})
		if err != nil {
			return userWriteError("update user password", err)
		}
		return recordEvent(ctx, q, EventPasswordChanged, actor, id, map[string]any{"authVersion": updated.AuthVersion})
	})
	if err != nil {
		return User{}, err
	}
	return updated, nil
}

// UpdateUserRole changes the role, bumps auth_version, and audits user.role_changed.
func (s *Store) UpdateUserRole(ctx context.Context, id, role, actor string) (User, error) {
	role = strings.TrimSpace(role)
	var updated User
	err := pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		q := s.q.WithTx(tx)
		user, roles, err := lockAdminState(ctx, q, id)
		if err != nil {
			return err
		}
		if !hasRole(roles, role) {
			return ErrRoleNotFound
		}
		if err := guardLastAdmin(ctx, q, user, roles, role, Status(user.Status)); err != nil {
			return err
		}
		updated, err = q.UpdateUserRole(ctx, UpdateUserRoleParams{ID: id, Role: role})
		if err != nil {
			return userWriteError("update user role", err)
		}
		if err := recordEvent(ctx, q, EventRoleChanged, actor, id, map[string]any{"from": user.Role, "to": role}); err != nil {
			return err
		}
		return signAwayAfterRootActivation(ctx, q, roles, updated)
	})
	if err != nil {
		return User{}, err
	}
	return updated, nil
}

// UpdateUserStatus changes the status, bumps auth_version, and audits user.status_changed.
func (s *Store) UpdateUserStatus(ctx context.Context, id string, status Status, actor string) (User, error) {
	status = Status(strings.TrimSpace(string(status)))
	if status == "" {
		return User{}, ErrInvalidStatus
	}
	var updated User
	err := pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		q := s.q.WithTx(tx)
		user, roles, err := lockAdminState(ctx, q, id)
		if err != nil {
			return err
		}
		if user.Bootstrap && status == StatusActive {
			return ErrBootstrapReactivation
		}
		if err := guardLastAdmin(ctx, q, user, roles, user.Role, status); err != nil {
			return err
		}
		updated, err = q.UpdateUserStatus(ctx, UpdateUserStatusParams{ID: id, Status: string(status)})
		if err != nil {
			return userWriteError("update user status", err)
		}
		if err := recordEvent(ctx, q, EventStatusChanged, actor, id, map[string]any{"from": user.Status, "to": string(status)}); err != nil {
			return err
		}
		return signAwayAfterRootActivation(ctx, q, roles, updated)
	})
	if err != nil {
		return User{}, err
	}
	return updated, nil
}

// UpdateUserDisplayName changes the display name without bumping auth_version and audits the change.
func (s *Store) UpdateUserDisplayName(ctx context.Context, id, displayName, actor string) (User, error) {
	var updated User
	err := pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		q := s.q.WithTx(tx)
		user, err := lockUser(ctx, q, id)
		if err != nil {
			return err
		}
		updated, err = q.UpdateUserDisplayName(ctx, UpdateUserDisplayNameParams{ID: id, DisplayName: displayName})
		if err != nil {
			return userWriteError("update user display name", err)
		}
		return recordEvent(ctx, q, EventDisplayNameChanged, actor, id, map[string]any{"from": user.DisplayName, "to": displayName})
	})
	if err != nil {
		return User{}, err
	}
	return updated, nil
}

// DeleteUser removes the account after the last-active-admin guard and audits user.deleted.
func (s *Store) DeleteUser(ctx context.Context, id, actor string) error {
	return pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		q := s.q.WithTx(tx)
		user, roles, err := lockAdminState(ctx, q, id)
		if err != nil {
			return err
		}
		if err := guardLastAdmin(ctx, q, user, roles, "", ""); err != nil {
			return err
		}
		rows, err := q.DeleteUser(ctx, id)
		if err != nil {
			return fmt.Errorf("users: delete user %q: %w", id, err)
		}
		if rows == 0 {
			return ErrUserNotFound
		}
		return recordEvent(ctx, q, EventDeleted, actor, id, map[string]any{"email": user.Email, "role": user.Role})
	})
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

// markBootstrapRoot sets the immutable deployer flag on id. BootstrapAdmin is
// the only caller; there is no clear path and the admin API never exposes the
// flag for writing, so a bootstrap account can never be re-armed.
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

// lockAdminState serializes role-tree and admin transitions before reading the target user.
func lockAdminState(ctx context.Context, q *Queries, id string) (User, []Role, error) {
	if err := q.LockRoleTree(ctx); err != nil {
		return User{}, nil, fmt.Errorf("users: lock role tree: %w", err)
	}
	roles, err := q.LockRoles(ctx)
	if err != nil {
		return User{}, nil, fmt.Errorf("users: lock roles: %w", err)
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
