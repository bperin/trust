package users

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"

	"github.com/bperin/trust/auth/password"
	"github.com/jackc/pgx/v5"
)

// BootstrapAdmin ensures a root-role admin account exists from spec
// ("email:password"). It is idempotent: once any root-role user exists it
// changes nothing, so restarts never reset credentials, add a second admin, or
// re-arm the deployer account. With no root user, it creates the account, or
// promotes and reactivates an existing non-root account that already owns the
// bootstrap email. The created or promoted account is marked bootstrap=true.
func BootstrapAdmin(ctx context.Context, store *Store, spec string) (User, bool, error) {
	spec = strings.TrimSpace(spec)
	if spec == "" {
		return User{}, false, nil
	}
	email, rawPassword, ok := strings.Cut(spec, ":")
	email = strings.TrimSpace(email)
	if !ok || email == "" || rawPassword == "" {
		return User{}, false, ErrInvalidBootstrapAdmin
	}
	root, err := rootRoleName(ctx, store)
	if err != nil {
		return User{}, false, err
	}
	users, err := store.ListUsers(ctx)
	if err != nil {
		return User{}, false, err
	}
	for _, user := range users {
		if user.Role == root {
			return user, false, nil
		}
	}
	hash, err := password.Hash(rawPassword)
	if err != nil {
		return User{}, false, fmt.Errorf("users: hash bootstrap password: %w", err)
	}
	return ensureBootstrapAdmin(ctx, store, email, hash, root)
}

func rootRoleName(ctx context.Context, store *Store) (string, error) {
	roles, err := store.ListRoles(ctx)
	if err != nil {
		return "", err
	}
	roots := rootRoleNames(roles)
	if len(roots) != 1 {
		return "", fmt.Errorf("users: bootstrap admin needs exactly one root role, got %d", len(roots))
	}
	return roots[0], nil
}

func ensureBootstrapAdmin(ctx context.Context, store *Store, email, hash, root string) (User, bool, error) {
	existing, err := store.GetUserByEmail(ctx, email)
	if err == nil {
		return promoteBootstrapAdmin(ctx, store, existing, hash, root)
	}
	if !errors.Is(err, ErrUserNotFound) {
		return User{}, false, err
	}
	created, err := store.CreateUser(ctx, CreateUserParams{
		Email: email, PasswordHash: hash, Role: root, Bootstrap: true, Actor: BootstrapActor,
	})
	if err != nil {
		return User{}, false, err
	}
	return created, true, nil
}

func promoteBootstrapAdmin(ctx context.Context, store *Store, existing User, hash, root string) (User, bool, error) {
	// The bootstrap flag is immutable and never re-armed: an account already
	// marked bootstrap is left untouched.
	if existing.Bootstrap {
		return existing, false, nil
	}
	if _, err := store.UpdateUserPassword(ctx, existing.ID, hash, BootstrapActor); err != nil {
		return User{}, false, err
	}
	updated, err := store.UpdateUserRole(ctx, existing.ID, root, BootstrapActor)
	if err != nil {
		return User{}, false, err
	}
	if Status(updated.Status) != StatusActive {
		updated, err = store.UpdateUserStatus(ctx, existing.ID, StatusActive, BootstrapActor)
		if err != nil {
			return User{}, false, err
		}
	}
	// Mark the flag only after the account is active: while it is being
	// promoted the bootstrap guard must not reject its own activation.
	updated, err = store.markBootstrapRoot(ctx, existing.ID)
	if err != nil {
		return User{}, false, err
	}
	return updated, true, nil
}

// BootstrapBoot is the startup outcome of the deployer sign-away rule.
type BootstrapBoot struct {
	Created    bool // this boot created or promoted the bootstrap admin
	Armed      bool // the bootstrap admin is active and still the only active root admin
	SignedAway bool // this boot disabled the bootstrap admin
	ID         string
	Email      string
	Role       string
}

// BootBootstrapAdmin applies the startup bootstrap policy: ensure the deployer
// account exists, sign it away when another active root admin is present, and
// refuse startup while an armed bootstrap admin is the only active root admin.
// The boot that creates the bootstrap admin is allowed to leave it armed.
func BootBootstrapAdmin(ctx context.Context, store *Store, spec string) (BootstrapBoot, error) {
	_, created, err := BootstrapAdmin(ctx, store, spec)
	if err != nil {
		return BootstrapBoot{}, err
	}
	boot, signedAway, err := SignAwayBootstrapAdmin(ctx, store)
	if err != nil {
		return BootstrapBoot{}, err
	}
	out := BootstrapBoot{Created: created, ID: boot.ID, Email: boot.Email, Role: boot.Role}
	switch {
	case signedAway:
		out.SignedAway = true
		return out, nil
	case boot.ID == "":
		return out, nil
	case created:
		out.Armed = true
		return out, nil
	default:
		out.Armed = true
		return out, fmt.Errorf("%w: %s is the only active root admin; create another root admin or renounce it before restarting",
			ErrBootstrapStillArmed, boot.Email)
	}
}

// SignAwayBootstrapAdmin disables the active bootstrap root admin once another
// active root admin exists (OpenZeppelin's deployer sign-away). It is
// idempotent. The returned user is the active bootstrap root admin, if any;
// changed reports whether this call disabled it. An armed bootstrap admin that
// is still the only kind of active root admin is returned with changed=false.
func SignAwayBootstrapAdmin(ctx context.Context, store *Store) (User, bool, error) {
	var boot User
	var disabledCount int
	err := pgx.BeginFunc(ctx, store.pool, func(tx pgx.Tx) error {
		q := store.q.WithTx(tx)
		if err := q.LockRoleTree(ctx); err != nil {
			return fmt.Errorf("users: lock role tree: %w", err)
		}
		roles, err := q.LockRoles(ctx)
		if err != nil {
			return fmt.Errorf("users: lock roles: %w", err)
		}
		users, err := q.ListUsers(ctx)
		if err != nil {
			return fmt.Errorf("users: list users: %w", err)
		}
		roots := rootRoleNames(roles)
		disabled, err := signAwayBootstraps(ctx, q, roots, users)
		if err != nil {
			return err
		}
		disabledCount = len(disabled)
		if disabledCount > 0 {
			boot = disabled[0]
			return nil
		}
		if armed, ok := bootstrapArmed(activeRootAdmins(users, roots)); ok {
			boot = armed
		}
		return nil
	})
	if err != nil {
		return User{}, false, err
	}
	return boot, disabledCount > 0, nil
}

// signAwayBootstrapsInTx locks active bootstrap root admins after a mutation
// created or promoted another active root admin. It runs in the mutation's
// transaction so both changes commit together.
func signAwayBootstrapsInTx(ctx context.Context, q *Queries, roots []string) error {
	users, err := q.ListUsers(ctx)
	if err != nil {
		return fmt.Errorf("users: list users: %w", err)
	}
	_, err = signAwayBootstraps(ctx, q, roots, users)
	return err
}

// signAwayAfterRootActivation applies the sign-away rule to the outcome of a
// user mutation: only a mutation that leaves the account as an active root
// admin can arm the rule.
func signAwayAfterRootActivation(ctx context.Context, q *Queries, roles []Role, user User) error {
	if Status(user.Status) != StatusActive || !slices.Contains(rootRoleNames(roles), user.Role) {
		return nil
	}
	return signAwayBootstrapsInTx(ctx, q, rootRoleNames(roles))
}

// signAwayBootstraps disables every active bootstrap root admin when at least
// one active non-bootstrap root admin exists. It returns the disabled accounts.
func signAwayBootstraps(ctx context.Context, q *Queries, roots []string, users []User) ([]User, error) {
	active := activeRootAdmins(users, roots)
	if !hasNonBootstrapRoot(active) {
		return nil, nil
	}
	disabled := make([]User, 0, len(active))
	for _, user := range active {
		if !user.Bootstrap {
			continue
		}
		updated, err := disableBootstrapRoot(ctx, q, user)
		if err != nil {
			return nil, err
		}
		disabled = append(disabled, updated)
	}
	return disabled, nil
}

func activeRootAdmins(users []User, roots []string) []User {
	active := make([]User, 0, len(users))
	for _, user := range users {
		if Status(user.Status) == StatusActive && slices.Contains(roots, user.Role) {
			active = append(active, user)
		}
	}
	return active
}

func hasNonBootstrapRoot(active []User) bool {
	for _, user := range active {
		if !user.Bootstrap {
			return true
		}
	}
	return false
}

// bootstrapArmed reports whether every active root admin is a bootstrap admin
// and returns the first one. With a non-bootstrap active root admin present the
// bootstrap admin is signed away, not armed.
func bootstrapArmed(active []User) (User, bool) {
	for _, user := range active {
		if !user.Bootstrap {
			return User{}, false
		}
	}
	if len(active) == 0 {
		return User{}, false
	}
	return active[0], true
}

func disableBootstrapRoot(ctx context.Context, q *Queries, user User) (User, error) {
	updated, err := q.UpdateUserStatus(ctx, UpdateUserStatusParams{ID: user.ID, Status: string(StatusDisabled)})
	if err != nil {
		return User{}, userWriteError("sign away bootstrap admin", err)
	}
	detail := map[string]any{"from": user.Status, "to": string(StatusDisabled), "role": user.Role}
	if err := recordEvent(ctx, q, EventBootstrapSignedAway, BootstrapActor, user.ID, detail); err != nil {
		return User{}, err
	}
	return updated, nil
}
