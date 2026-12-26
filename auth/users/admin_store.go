package users

import (
	"context"
	"log/slog"
	"net/http"

	"github.com/bperin/trust/auth/httpauth"
	"github.com/bperin/trust/auth/httpauthadmin"
)

// AdminRoleStore adapts Store to httpauthadmin.Store and reloads an owning Auth after writes.
type AdminRoleStore struct {
	store  *Store
	reload func(context.Context) error
}

var _ httpauthadmin.Store = (*AdminRoleStore)(nil)

// NewAdminRoleStore returns an httpauthadmin.Store backed by store.
func NewAdminRoleStore(store *Store) *AdminRoleStore {
	return &AdminRoleStore{store: store}
}

// ListRoles returns every role as an httpauth.Role.
func (s *AdminRoleStore) ListRoles(ctx context.Context) ([]httpauth.Role, error) {
	roles, err := s.store.ListRoles(ctx)
	if err != nil {
		return nil, err
	}
	out := make([]httpauth.Role, 0, len(roles))
	for _, role := range roles {
		out = append(out, httpauthRoleOf(role))
	}
	return out, nil
}

// UpsertRole saves role through the domain role-tree validation.
func (s *AdminRoleStore) UpsertRole(ctx context.Context, role httpauth.Role) error {
	if _, err := s.store.UpsertRole(ctx, Role{
		Name: role.Name, Admin: role.Admin, Capabilities: role.Capabilities,
	}); err != nil {
		return err
	}
	return s.reloadAfterWrite(ctx)
}

// DeleteRole removes the named role when no user or child role references it.
func (s *AdminRoleStore) DeleteRole(ctx context.Context, name string) error {
	if err := s.store.DeleteRole(ctx, name); err != nil {
		return err
	}
	return s.reloadAfterWrite(ctx)
}

func (s *AdminRoleStore) reloadAfterWrite(ctx context.Context) error {
	if s.reload == nil {
		return nil
	}
	if err := s.reload(ctx); err != nil {
		slog.Error("users: role change committed but live reload failed", "error", err)
		return err
	}
	return nil
}

func httpauthRoleOf(role Role) httpauth.Role {
	return httpauth.Role{Name: role.Name, Admin: role.Admin, Capabilities: role.Capabilities}
}

// AdminHandler returns trust's embeddable role-admin handler backed by this
// Auth's role store. The embedded UI and its GET/PUT/DELETE /api/roles routes
// send no Authorization header, so do not mount it unauthenticated; T04's
// Next.js dashboard is the real UI. It is exposed for callers that supply their
// own gate.
func (a *Auth) AdminHandler(catalog httpauth.CapabilityCatalog) http.Handler {
	return httpauthadmin.NewAdminHandler(&AdminRoleStore{store: a.store, reload: a.ReloadRoles}, catalog)
}
