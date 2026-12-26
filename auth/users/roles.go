package users

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"github.com/jackc/pgx/v5"
)

// ListRoles returns every role ordered by name.
func (s *Store) ListRoles(ctx context.Context) ([]Role, error) {
	roles, err := s.q.ListRoles(ctx)
	if err != nil {
		return nil, fmt.Errorf("users: list roles: %w", err)
	}
	return roles, nil
}

// GetRole returns the named role or ErrRoleNotFound.
func (s *Store) GetRole(ctx context.Context, name string) (Role, error) {
	role, err := s.q.GetRole(ctx, strings.TrimSpace(name))
	if errors.Is(err, pgx.ErrNoRows) {
		return Role{}, ErrRoleNotFound
	}
	if err != nil {
		return Role{}, fmt.Errorf("users: get role %q: %w", name, err)
	}
	return role, nil
}

// UpsertRole validates the admin tree, then inserts or updates the role.
func (s *Store) UpsertRole(ctx context.Context, role Role) (Role, error) {
	name := strings.TrimSpace(role.Name)
	admin := strings.TrimSpace(role.Admin)
	if name == "" {
		return Role{}, ErrEmptyRoleName
	}
	capabilities := normalizeCapabilities(role.Capabilities)
	var saved Role
	err := pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		q := s.q.WithTx(tx)
		if err := q.LockRoleTree(ctx); err != nil {
			return fmt.Errorf("users: lock role tree: %w", err)
		}
		existing, err := q.LockRoles(ctx)
		if err != nil {
			return fmt.Errorf("users: lock roles: %w", err)
		}
		candidate := replaceRole(existing, Role{Name: name, Admin: admin, Capabilities: capabilities})
		if err := validateRoleTree(candidate); err != nil {
			return err
		}
		saved, err = q.UpsertRole(ctx, UpsertRoleParams{Name: name, Admin: admin, Capabilities: capabilities})
		if err != nil {
			return fmt.Errorf("users: upsert role %q: %w", name, err)
		}
		return nil
	})
	if err != nil {
		return Role{}, err
	}
	return saved, nil
}

// DeleteRole removes a leaf role that no user holds.
func (s *Store) DeleteRole(ctx context.Context, name string) error {
	name = strings.TrimSpace(name)
	return pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		q := s.q.WithTx(tx)
		if err := q.LockRoleTree(ctx); err != nil {
			return fmt.Errorf("users: lock role tree: %w", err)
		}
		roles, err := q.LockRoles(ctx)
		if err != nil {
			return fmt.Errorf("users: lock roles: %w", err)
		}
		if !hasRole(roles, name) {
			return ErrRoleNotFound
		}
		inUse, err := roleInUse(ctx, q, name)
		if err != nil {
			return err
		}
		if inUse {
			return fmt.Errorf("%w: %s", ErrRoleInUse, name)
		}
		rows, err := q.DeleteRole(ctx, name)
		if err != nil {
			return fmt.Errorf("users: delete role %q: %w", name, err)
		}
		if rows == 0 {
			return ErrRoleNotFound
		}
		return nil
	})
}

func roleInUse(ctx context.Context, q *Queries, name string) (bool, error) {
	children, err := q.CountRoleChildren(ctx, name)
	if err != nil {
		return false, fmt.Errorf("users: count child roles: %w", err)
	}
	assigned, err := q.CountRoleUsers(ctx, name)
	if err != nil {
		return false, fmt.Errorf("users: count role users: %w", err)
	}
	return children > 0 || assigned > 0, nil
}
