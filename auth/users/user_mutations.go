package users

import (
	"context"
	"fmt"
	"strings"

	"github.com/bperin/trust/auth/password"
	"github.com/jackc/pgx/v5"
)

// UserPatch is an atomic partial account update applied by PatchUserAs. Nil
// fields stay unchanged; Password is a raw password hashed after authorization
// in the same transaction.
type UserPatch struct {
	DisplayName *string
	Role        *string
	Status      *Status
	Password    *string
}

// CreateUser creates an active account without caller authorization.
func (s *Store) CreateUser(ctx context.Context, params CreateUserParams) (User, error) {
	return s.createUser(ctx, nil, params)
}

// CreateUserAs creates an active account after re-checking caller's management
// authority over role on the locked role rows of the same transaction.
func (s *Store) CreateUserAs(ctx context.Context, caller Actor, params CreateUserParams) (User, error) {
	return s.createUser(ctx, &caller, params)
}

func (s *Store) createUser(ctx context.Context, caller *Actor, params CreateUserParams) (User, error) {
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
		roles, err := lockMutationRoles(ctx, tx, q, caller)
		if err != nil {
			return err
		}
		if caller != nil {
			actor, _, err := lockGuardedActor(ctx, q, *caller, "")
			if err != nil {
				return err
			}
			authority, err := newLockedAuthority(roles, actor)
			if err != nil {
				return err
			}
			if err := authority.authorizeUserCreate(role); err != nil {
				return err
			}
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
		return User{}, guardedMutationError(caller, err)
	}
	return created, nil
}

// PatchUserAs applies patch atomically after re-checking the caller's management
// authority over the locked target user and any role the patch assigns.
func (s *Store) PatchUserAs(ctx context.Context, caller Actor, id string, patch UserPatch) (User, error) {
	var updated User
	err := pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		q := s.q.WithTx(tx)
		roles, err := lockMutationRoles(ctx, tx, q, &caller)
		if err != nil {
			return err
		}
		actor, user, err := lockGuardedActor(ctx, q, caller, id)
		if err != nil {
			return err
		}
		authority, err := newLockedAuthority(roles, actor)
		if err != nil {
			return err
		}
		if err := authority.authorizeUserPatch(user.Role, patch.Role); err != nil {
			return err
		}
		updated, err = applyUserPatchTx(ctx, q, roles, user, actor.ID, patch)
		return err
	})
	if err != nil {
		return User{}, guardedMutationError(&caller, err)
	}
	return updated, nil
}

// applyUserPatchTx applies the fields in order inside one transaction: a
// multi-field patch is atomic and each audit event and auth_version bump
// matches the single-field Store operation it replaces.
func applyUserPatchTx(ctx context.Context, q *Queries, roles []Role, user User, actor string, patch UserPatch) (User, error) {
	w := userWriter{q: q, roles: roles, actor: actor}
	updated := user
	var err error
	if patch.DisplayName != nil {
		if updated, err = w.displayName(ctx, updated, *patch.DisplayName); err != nil {
			return User{}, err
		}
	}
	if patch.Role != nil {
		if updated, err = w.role(ctx, updated, *patch.Role); err != nil {
			return User{}, err
		}
	}
	if patch.Status != nil {
		if updated, err = w.status(ctx, updated, *patch.Status); err != nil {
			return User{}, err
		}
	}
	return w.applyPassword(ctx, updated, patch.Password)
}

// UpdateUserPassword stores a new password hash, bumps auth_version, and audits user.password_changed.
func (s *Store) UpdateUserPassword(ctx context.Context, id, passwordHash, actor string) (User, error) {
	return s.updateUserFields(ctx, id, actor, false, func(w userWriter, user User) (User, error) {
		return w.password(ctx, user, passwordHash)
	})
}

// UpdateUserRole changes the role, bumps auth_version, and audits user.role_changed.
func (s *Store) UpdateUserRole(ctx context.Context, id, role, actor string) (User, error) {
	return s.updateUserFields(ctx, id, actor, true, func(w userWriter, user User) (User, error) {
		return w.role(ctx, user, role)
	})
}

// UpdateUserStatus changes the status, bumps auth_version, and audits user.status_changed.
func (s *Store) UpdateUserStatus(ctx context.Context, id string, status Status, actor string) (User, error) {
	if Status(strings.TrimSpace(string(status))) == "" {
		return User{}, ErrInvalidStatus
	}
	return s.updateUserFields(ctx, id, actor, true, func(w userWriter, user User) (User, error) {
		return w.status(ctx, user, status)
	})
}

// UpdateUserDisplayName changes the display name without bumping auth_version and audits the change.
func (s *Store) UpdateUserDisplayName(ctx context.Context, id, displayName, actor string) (User, error) {
	return s.updateUserFields(ctx, id, actor, false, func(w userWriter, user User) (User, error) {
		return w.displayName(ctx, user, displayName)
	})
}

// updateUserFields runs a system-level user field mutation in one transaction.
// Admin transitions take the role-tree lock before locking the target user.
func (s *Store) updateUserFields(ctx context.Context, id, actor string, admin bool, apply func(userWriter, User) (User, error)) (User, error) {
	var updated User
	err := pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		q := s.q.WithTx(tx)
		user, roles, err := lockUserForField(ctx, q, id, admin)
		if err != nil {
			return err
		}
		updated, err = apply(userWriter{q: q, roles: roles, actor: actor}, user)
		return err
	})
	if err != nil {
		return User{}, err
	}
	return updated, nil
}

// lockUserForField takes the locks a system-level user field mutation needs.
func lockUserForField(ctx context.Context, q *Queries, id string, admin bool) (User, []Role, error) {
	if admin {
		return lockAdminState(ctx, q, id)
	}
	user, err := lockUser(ctx, q, id)
	return user, nil, err
}

// DeleteUser removes the account after the last-active-admin guard and audits user.deleted.
func (s *Store) DeleteUser(ctx context.Context, id, actor string) error {
	return s.deleteUser(ctx, nil, id, actor)
}

// DeleteUserAs removes the account after re-checking the caller's management
// authority over the locked user's role in the same transaction.
func (s *Store) DeleteUserAs(ctx context.Context, caller Actor, id string) error {
	return s.deleteUser(ctx, &caller, id, caller.ID)
}

func (s *Store) deleteUser(ctx context.Context, caller *Actor, id, actor string) error {
	err := pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		q := s.q.WithTx(tx)
		var user User
		var roles []Role
		var effective Actor
		var err error
		if caller == nil {
			user, roles, err = lockAdminState(ctx, q, id)
		} else {
			roles, err = lockMutationRoles(ctx, tx, q, caller)
			if err == nil {
				effective, user, err = lockGuardedActor(ctx, q, *caller, id)
			}
		}
		if err != nil {
			return err
		}
		if caller != nil {
			authority, err := newLockedAuthority(roles, effective)
			if err != nil {
				return err
			}
			if err := authority.authorizeUserDelete(user.Role); err != nil {
				return err
			}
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
	return guardedMutationError(caller, err)
}

// userWriter applies user field changes and their audit events inside a
// transaction that already holds the role tree and the target user row.
type userWriter struct {
	q     *Queries
	roles []Role
	actor string
}

func (w userWriter) displayName(ctx context.Context, user User, value string) (User, error) {
	updated, err := w.q.UpdateUserDisplayName(ctx, UpdateUserDisplayNameParams{ID: user.ID, DisplayName: value})
	if err != nil {
		return User{}, userWriteError("update user display name", err)
	}
	if err := recordEvent(ctx, w.q, EventDisplayNameChanged, w.actor, user.ID, map[string]any{"from": user.DisplayName, "to": value}); err != nil {
		return User{}, err
	}
	return updated, nil
}

func (w userWriter) role(ctx context.Context, user User, role string) (User, error) {
	role = strings.TrimSpace(role)
	if !hasRole(w.roles, role) {
		return User{}, ErrRoleNotFound
	}
	if err := guardLastAdmin(ctx, w.q, user, w.roles, role, Status(user.Status)); err != nil {
		return User{}, err
	}
	updated, err := w.q.UpdateUserRole(ctx, UpdateUserRoleParams{ID: user.ID, Role: role})
	if err != nil {
		return User{}, userWriteError("update user role", err)
	}
	if err := recordEvent(ctx, w.q, EventRoleChanged, w.actor, user.ID, map[string]any{"from": user.Role, "to": role}); err != nil {
		return User{}, err
	}
	if err := signAwayAfterRootActivation(ctx, w.q, w.roles, updated); err != nil {
		return User{}, err
	}
	return updated, nil
}

func (w userWriter) status(ctx context.Context, user User, status Status) (User, error) {
	status = Status(strings.TrimSpace(string(status)))
	if status != StatusActive && status != StatusDisabled {
		return User{}, ErrInvalidStatus
	}
	if user.Bootstrap && status == StatusActive {
		return User{}, ErrBootstrapReactivation
	}
	if err := guardLastAdmin(ctx, w.q, user, w.roles, user.Role, status); err != nil {
		return User{}, err
	}
	updated, err := w.q.UpdateUserStatus(ctx, UpdateUserStatusParams{ID: user.ID, Status: string(status)})
	if err != nil {
		return User{}, userWriteError("update user status", err)
	}
	if err := recordEvent(ctx, w.q, EventStatusChanged, w.actor, user.ID, map[string]any{"from": user.Status, "to": string(status)}); err != nil {
		return User{}, err
	}
	if err := signAwayAfterRootActivation(ctx, w.q, w.roles, updated); err != nil {
		return User{}, err
	}
	return updated, nil
}

func (w userWriter) password(ctx context.Context, user User, passwordHash string) (User, error) {
	updated, err := w.q.UpdateUserPassword(ctx, UpdateUserPasswordParams{ID: user.ID, PasswordHash: passwordHash})
	if err != nil {
		return User{}, userWriteError("update user password", err)
	}
	if err := recordEvent(ctx, w.q, EventPasswordChanged, w.actor, user.ID, map[string]any{"authVersion": updated.AuthVersion}); err != nil {
		return User{}, err
	}
	return updated, nil
}

func (w userWriter) applyPassword(ctx context.Context, user User, raw *string) (User, error) {
	if raw == nil {
		return user, nil
	}
	hash, err := password.Hash(*raw)
	if err != nil {
		return User{}, err
	}
	return w.password(ctx, user, hash)
}
