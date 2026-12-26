package users

import (
	"context"
	"errors"

	huma "github.com/danielgtaylor/huma/v2"
)

// requireManage rejects callers that hold no admin-tree authority over
// targetRole. The 403 carries no WWW-Authenticate challenge: the caller is
// authenticated, just outside the role tree.
func (h *rbacHandlers) requireManage(actor User, targetRole string) error {
	if h.auth.CanManage(actor.Role, targetRole) {
		return nil
	}
	return huma.Error403Forbidden("caller role cannot manage the target role")
}

// authorizeRoleUpsert enforces the tree rules for PUT /api/roles/{name}: an
// existing role needs CanManage over it, and the admin parent must be the
// caller's own role or a role the caller manages. New roles use the same
// parent condition; root holders pass every check.
func (h *rbacHandlers) authorizeRoleUpsert(ctx context.Context, actor User, name, parent string) error {
	_, err := h.auth.store.GetRole(ctx, name)
	existing := err == nil
	if err != nil && !errors.Is(err, ErrRoleNotFound) {
		return rbacError(err)
	}
	if existing {
		if err := h.requireManage(actor, name); err != nil {
			return err
		}
	}
	// The root role keeps its empty admin parent: editing its capabilities is
	// not a second root. requireManage above already restricted existing roles
	// to the root holder.
	if parent == "" && name == h.auth.currentRoles().Root() {
		return nil
	}
	if parent == actor.Role || h.auth.CanManage(actor.Role, parent) {
		return nil
	}
	return huma.Error403Forbidden("caller role cannot manage the requested admin parent")
}
