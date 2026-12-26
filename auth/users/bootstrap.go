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

// BootstrapAdmin ensures a final (non-bootstrap) root-role admin account exists
// from spec ("email:password"); it is the provisioning path used by
// `trustauth init --bootstrap-admin`. It is idempotent: once a final root admin
// or another active root admin exists it changes nothing, so repeated inits
// never reset credentials or add a second admin. With no root user it creates
// the account, or promotes and reactivates an existing account that owns the
// spec email. It also repairs a database left with only armed bootstrap root
// admins by a pre-fix deployer init: it creates the requested final root admin
// and signs the armed bootstrap admins away in the same transaction. The result
// is a normal root admin (bootstrap=false), so a later BootBootstrapAdmin
// starts cleanly; only the deployer boot path arms the bootstrap flag.
func BootstrapAdmin(ctx context.Context, store *Store, spec string) (User, bool, error) {
	return provisionRootAdmin(ctx, store, spec, false)
}

// bootstrapDeployer is the deployer path: it provisions the root admin as an
// armed bootstrap account when no root user exists.
func bootstrapDeployer(ctx context.Context, store *Store, spec string) (User, bool, error) {
	return provisionRootAdmin(ctx, store, spec, true)
}

func provisionRootAdmin(ctx context.Context, store *Store, spec string, armed bool) (User, bool, error) {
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
	_, armedState := bootstrapArmed(activeRootAdmins(users, []string{root}))
	if armed || !armedState {
		for _, user := range users {
			if user.Role == root {
				return user, false, nil
			}
		}
	}
	hash, err := password.Hash(rawPassword)
	if err != nil {
		return User{}, false, fmt.Errorf("users: hash bootstrap password: %w", err)
	}
	if !armed {
		if existing := bootstrapAccountByEmail(users, email); existing != nil {
			return convertArmedBootstrapRoot(ctx, store, *existing, hash, root)
		}
	}
	return ensureRootAdmin(ctx, store, email, hash, root, armed)
}

// bootstrapAccountByEmail returns the bootstrap-flagged account holding email,
// if any. Converting it to the requested final root admin is the only way to
// repair an armed bootstrap that owns the spec email.
func bootstrapAccountByEmail(users []User, email string) *User {
	email = normalizeEmail(email)
	for i := range users {
		if users[i].Bootstrap && normalizeEmail(users[i].Email) == email {
			return &users[i]
		}
	}
	return nil
}

// convertArmedBootstrapRoot turns an existing armed bootstrap account into the
// requested final root admin and signs every other armed bootstrap root admin
// away, in one transaction. The account keeps its identity, so the requested
// email becomes an active bootstrap=false root admin instead of conflicting
// with the armed account that must be signed away.
func convertArmedBootstrapRoot(ctx context.Context, store *Store, existing User, hash, root string) (User, bool, error) {
	var saved User
	var changed bool
	err := pgx.BeginFunc(ctx, store.pool, func(tx pgx.Tx) error {
		q := store.q.WithTx(tx)
		roles, err := lockRoleRows(ctx, q)
		if err != nil {
			return err
		}
		user, err := lockUser(ctx, q, existing.ID)
		if err != nil {
			return err
		}
		if !user.Bootstrap {
			saved = user
			return nil
		}
		user, err = q.SetUserBootstrap(ctx, SetUserBootstrapParams{ID: user.ID, Bootstrap: false})
		if err != nil {
			return fmt.Errorf("users: clear bootstrap flag for %q: %w", existing.ID, err)
		}
		if err := recordEvent(ctx, q, EventBootstrapFinalized, BootstrapActor, user.ID,
			map[string]any{"from": true, "to": false, "role": root}); err != nil {
			return err
		}
		w := userWriter{q: q, roles: roles, actor: BootstrapActor}
		if user, err = w.password(ctx, user, hash); err != nil {
			return err
		}
		if user.Role != root {
			if user, err = w.role(ctx, user, root); err != nil {
				return err
			}
		}
		if Status(user.Status) != StatusActive {
			if user, err = w.status(ctx, user, StatusActive); err != nil {
				return err
			}
		}
		if err := signAwayBootstrapsInTx(ctx, q, rootRoleNames(roles)); err != nil {
			return err
		}
		saved, changed = user, true
		return nil
	})
	if err != nil {
		return User{}, false, err
	}
	return saved, changed, nil
}

func rootRoleName(ctx context.Context, store *Store) (string, error) {
	roles, err := store.ListRoles(ctx)
	if err != nil {
		return "", err
	}
	root := soleRootRole(roles)
	if root == "" {
		return "", fmt.Errorf("users: bootstrap admin needs exactly one root role, got %d", len(rootRoleNames(roles)))
	}
	return root, nil
}

func ensureRootAdmin(ctx context.Context, store *Store, email, hash, root string, armed bool) (User, bool, error) {
	existing, err := store.GetUserByEmail(ctx, email)
	if err == nil {
		return promoteRootAdmin(ctx, store, existing, hash, root, armed)
	}
	if !errors.Is(err, ErrUserNotFound) {
		return User{}, false, err
	}
	created, err := store.CreateUser(ctx, CreateUserParams{
		Email: email, PasswordHash: hash, Role: root, Bootstrap: armed, Actor: BootstrapActor,
	})
	if err != nil {
		return User{}, false, err
	}
	return created, true, nil
}

func promoteRootAdmin(ctx context.Context, store *Store, existing User, hash, root string, armed bool) (User, bool, error) {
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
	if armed {
		// Mark the flag only after the account is active: while it is being
		// promoted the bootstrap guard must not reject its own activation.
		updated, err = store.markBootstrapRoot(ctx, existing.ID)
		if err != nil {
			return User{}, false, err
		}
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
	_, created, err := bootstrapDeployer(ctx, store, spec)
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
		roles, err := lockRoleRows(ctx, q)
		if err != nil {
			return err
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
