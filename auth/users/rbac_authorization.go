package users

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"

	"github.com/bperin/trust/auth/httpauth"
	huma "github.com/danielgtaylor/huma/v2"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
)

// Authorization sentinels returned by actor-aware Store mutations.
var (
	// ErrManageDenied reports that the caller has no admin-tree authority over the target role.
	ErrManageDenied = errors.New("users: caller role cannot manage the target role")
	// ErrCapabilityEscalation reports a role write requesting capabilities the caller does not hold.
	ErrCapabilityEscalation = errors.New("users: caller cannot grant capabilities it does not hold")
	// ErrAuthorityUnconfirmed reports that a non-root caller's authority could not be confirmed before the role-lock wait budget elapsed.
	ErrAuthorityUnconfirmed = errors.New("users: caller authority could not be confirmed against the current role tree")
)

// Actor identifies the authenticated caller whose authority a guarded Store mutation re-checks on locked rows.
type Actor struct {
	ID   string
	Role string
}

// nonRootLockWait bounds how long a non-root guarded mutation waits for the
// role-tree advisory lock before failing closed with ErrAuthorityUnconfirmed.
const nonRootLockWait = "1000ms"

// lockedAuthority evaluates a caller's management and capability authority over
// the role rows locked by the current mutation.
type lockedAuthority struct {
	caller Actor
	set    *httpauth.RoleSet
}

// newLockedAuthority builds the authority view from the role rows locked by the current mutation.
func newLockedAuthority(roles []Role, caller Actor) (*lockedAuthority, error) {
	set, err := roleSetFromRoles(roles)
	if err != nil {
		return nil, fmt.Errorf("users: build locked role tree: %w", err)
	}
	return &lockedAuthority{caller: caller, set: set}, nil
}

func (a *lockedAuthority) isRoot() bool {
	return a.set.Has(a.caller.Role) && a.caller.Role == a.set.Root()
}

func (a *lockedAuthority) canManage(target string) bool {
	return a.set.Has(a.caller.Role) && a.set.CanManage(a.caller.Role, target)
}

func (a *lockedAuthority) canManageParent(parent string) bool {
	return a.canManage(parent) || (a.set.Has(a.caller.Role) && parent == a.caller.Role)
}

func (a *lockedAuthority) covers(requested []string) bool {
	return a.set.AllowsRoles([]string{a.caller.Role}, normalizeCapabilities(requested)...)
}

// authorizeUserPatch requires management authority over the locked user's
// current role and over any role the patch assigns.
func (a *lockedAuthority) authorizeUserPatch(currentRole string, nextRole *string) error {
	if !a.canManage(currentRole) {
		return ErrManageDenied
	}
	if nextRole != nil && !a.canManage(strings.TrimSpace(*nextRole)) {
		return ErrManageDenied
	}
	return nil
}

// authorizeUserCreate requires management authority over the new account's role.
func (a *lockedAuthority) authorizeUserCreate(role string) error {
	if !a.canManage(role) {
		return ErrManageDenied
	}
	return nil
}

// authorizeUserDelete requires management authority over the locked user's role.
func (a *lockedAuthority) authorizeUserDelete(role string) error {
	if !a.canManage(role) {
		return ErrManageDenied
	}
	return nil
}

// authorizeRoleUpsert enforces the tree and delegation rules for a role write on
// locked rows: an existing role must be managed, the admin parent must be the
// caller's own role or a role the caller manages, and a non-root caller may
// request only capabilities its own role already holds.
func (a *lockedAuthority) authorizeRoleUpsert(name, parent string, capabilities []string) error {
	if a.set.Has(name) && !a.canManage(name) {
		return ErrManageDenied
	}
	if parent != "" || name != a.set.Root() {
		if !a.canManageParent(parent) {
			return ErrManageDenied
		}
	}
	if !a.isRoot() && !a.covers(capabilities) {
		return ErrCapabilityEscalation
	}
	return nil
}

// authorizeRoleDelete requires management authority over the named role on locked rows.
func (a *lockedAuthority) authorizeRoleDelete(name string) error {
	if !a.canManage(name) {
		return ErrManageDenied
	}
	return nil
}

// lockGuardedRoleTree serializes a guarded mutation with role-tree changes.
// The root caller waits for the role-tree advisory lock; every other caller
// waits at most nonRootLockWait, then fails closed so authority is never
// assumed from a stale snapshot.
func lockGuardedRoleTree(ctx context.Context, tx pgx.Tx, q *Queries, caller Actor) ([]Role, error) {
	snapshot, err := q.ListRoles(ctx)
	if err != nil {
		return nil, fmt.Errorf("users: read role tree for lock policy: %w", err)
	}
	root := soleRootRole(snapshot)
	bounded := root == "" || caller.Role != root
	if bounded {
		if _, err := tx.Exec(ctx, "SET LOCAL lock_timeout = '"+nonRootLockWait+"'"); err != nil {
			return nil, fmt.Errorf("users: bound role-tree lock wait: %w", err)
		}
	}
	if err := q.LockRoleTree(ctx); err != nil {
		if bounded && isLockTimeout(err) {
			return nil, ErrAuthorityUnconfirmed
		}
		return nil, fmt.Errorf("users: lock role tree: %w", err)
	}
	roles, err := q.LockRoles(ctx)
	if err != nil {
		return nil, fmt.Errorf("users: lock roles: %w", err)
	}
	return roles, nil
}

// lockMutationRoles locks the role rows for a guarded (caller != nil) or
// trusted system mutation.
func lockMutationRoles(ctx context.Context, tx pgx.Tx, q *Queries, caller *Actor) ([]Role, error) {
	if caller == nil {
		return lockRoleRows(ctx, q)
	}
	return lockGuardedRoleTree(ctx, tx, q, *caller)
}

// lockGuardedActor reconciles the caller snapshot resolved by the middleware
// with the caller's locked user row after the role tree and role rows are
// locked. The effective Actor is rebuilt from that row's current role; a
// deleted or inactive caller has no authority. When targetID names another
// account both user rows are locked in ID order (or the caller row is reused
// when caller and target are the same account) and the target row is returned
// for the mutation's authorization check.
func lockGuardedActor(ctx context.Context, q *Queries, caller Actor, targetID string) (Actor, User, error) {
	ids := []string{caller.ID}
	if targetID != "" && targetID != caller.ID {
		ids = append(ids, targetID)
	}
	slices.Sort(ids)
	var callerRow, targetRow User
	for _, id := range ids {
		row, err := q.GetUserForUpdate(ctx, id)
		if errors.Is(err, pgx.ErrNoRows) {
			if id == caller.ID {
				return Actor{}, User{}, ErrManageDenied
			}
			return Actor{}, User{}, ErrUserNotFound
		}
		if err != nil {
			return Actor{}, User{}, fmt.Errorf("users: lock user %q: %w", id, err)
		}
		if id == caller.ID {
			callerRow = row
			if id == targetID {
				targetRow = row
			}
			continue
		}
		targetRow = row
	}
	if Status(callerRow.Status) != StatusActive {
		return Actor{}, User{}, ErrManageDenied
	}
	return Actor{ID: callerRow.ID, Role: callerRow.Role}, targetRow, nil
}

// guardedMutationError maps a lock wait timeout inside a guarded mutation to ErrAuthorityUnconfirmed.
func guardedMutationError(caller *Actor, err error) error {
	if err != nil && caller != nil && isLockTimeout(err) {
		return ErrAuthorityUnconfirmed
	}
	return err
}

// isLockTimeout reports whether err is PostgreSQL lock_not_available (lock_timeout).
func isLockTimeout(err error) bool {
	var pgErr *pgconn.PgError
	return errors.As(err, &pgErr) && pgErr.Code == "55P03"
}

// requireManage rejects callers that hold no admin-tree authority over
// targetRole. The 403 carries no WWW-Authenticate challenge: the caller is
// authenticated, just outside the role tree.
func (h *rbacHandlers) requireManage(actor User, targetRole string) error {
	if h.auth.canManageForWrite(actor.Role, targetRole) {
		return nil
	}
	return huma.Error403Forbidden("caller role cannot manage the target role")
}

// authorizeRoleUpsert is the handler pre-check for PUT /api/roles/{name}: an
// existing role needs CanManage over it, and the admin parent must be the
// caller's own role or a role the caller manages. The Store repeats these rules
// on locked rows, including the delegated-capability subset rule.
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
	if h.auth.canManageParentForWrite(actor.Role, parent) {
		return nil
	}
	return huma.Error403Forbidden("caller role cannot manage the requested admin parent")
}
