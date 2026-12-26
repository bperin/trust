package users

import (
	"errors"
	"net/http"
	"slices"
	"testing"

	"github.com/bperin/trust/auth/password"
)

// demotedRootInFlight queues a root demotion, then an in-flight request from
// the about-to-be-demoted root behind it on the role-tree lock, releases the
// lock, and returns the outcome of the queued request. prepare runs before the
// lock is held so a case can seed its target.
func demotedRootInFlight(
	t *testing.T,
	prepare func(fx *rbacFixture, root2 User),
	attack func(fx *rbacFixture, root2 User, token string) <-chan attackGoResult,
) (*rbacFixture, User, attackGoResult) {
	t.Helper()
	fx := openRBACFixture(t)
	ctx := t.Context()
	root2 := mustCreateUser(t, fx.env.store, CreateUserParams{
		Email: "root2@example.test", PasswordHash: mustHashPassword(t, "root2-secret"), Role: "admin",
	})
	token := fx.loginToken(t, root2.Email, "root2-secret")
	if prepare != nil {
		prepare(fx, root2)
	}
	release := holdRoleTreeLock(t, fx.env.pool)

	// Root 1 revokes root 2's root role; its transaction waits on the lock first.
	demoteCh := attackGoRequest(ctx, http.MethodPatch, fx.server.URL+"/api/users/"+root2.ID, fx.adminToken,
		mustJSON(t, UpdateUserRequest{Role: attackPtr("viewer")}))
	waitForAdvisoryWaiters(t, fx.env.pool, 1)

	// Root 2 resolved as an active root before the demotion committed and now
	// queues its request behind root 1 on the role-tree lock.
	attackCh := attack(fx, root2, token)
	waitForAdvisoryWaiters(t, fx.env.pool, 2)

	release()
	demoteRes := awaitAttackResult(t, demoteCh, "root demotion")
	if demoteRes.status != http.StatusOK {
		t.Fatalf("root demotion status = %d, want 200: %s", demoteRes.status, demoteRes.body)
	}
	return fx, root2, awaitAttackResult(t, attackCh, "demoted root's queued request")
}

// TestDemotedRootInFlightGuardedMutationsAreDenied pins the Finding 1 fix on
// every guarded path: after the demotion commits, the caller's locked user row
// (now viewer) decides authority, not the middleware's admin snapshot.
func TestDemotedRootInFlightGuardedMutationsAreDenied(t *testing.T) {
	t.Run("user patch", func(t *testing.T) {
		fx, root2, res := demotedRootInFlight(t, nil,
			func(fx *rbacFixture, root2 User, token string) <-chan attackGoResult {
				return attackGoRequest(t.Context(), http.MethodPatch, fx.server.URL+"/api/users/"+root2.ID, token,
					mustJSON(t, UpdateUserRequest{Role: attackPtr("admin")}))
			})
		if res.status != http.StatusForbidden {
			t.Errorf("demoted root's queued self PATCH status = %d, want 403: %s", res.status, res.body)
		}
		if after := storedUser(t, fx.env.store, root2.ID); after.Role != "viewer" {
			t.Errorf("root2 role after denied PATCH = %q, want viewer", after.Role)
		}
	})

	t.Run("user create", func(t *testing.T) {
		fx, _, res := demotedRootInFlight(t, nil,
			func(fx *rbacFixture, _ User, token string) <-chan attackGoResult {
				return attackGoRequest(t.Context(), http.MethodPost, fx.server.URL+"/api/users", token,
					`{"email":"fresh@example.test","password":"fresh-secret","role":"viewer"}`)
			})
		if res.status != http.StatusForbidden {
			t.Errorf("demoted root's queued user create status = %d, want 403: %s", res.status, res.body)
		}
		if _, err := fx.env.store.GetUserByEmail(t.Context(), "fresh@example.test"); !errors.Is(err, ErrUserNotFound) {
			t.Errorf("created user lookup error = %v, want %v", err, ErrUserNotFound)
		}
	})

	t.Run("user delete", func(t *testing.T) {
		fx, _, res := demotedRootInFlight(t, nil,
			func(fx *rbacFixture, _ User, token string) <-chan attackGoResult {
				return attackGoRequest(t.Context(), http.MethodDelete, fx.server.URL+"/api/users/"+fx.viewer.ID, token, "")
			})
		if res.status != http.StatusForbidden {
			t.Errorf("demoted root's queued user delete status = %d, want 403: %s", res.status, res.body)
		}
		if _, err := fx.env.store.GetUser(t.Context(), fx.viewer.ID); err != nil {
			t.Errorf("viewer after denied delete: %v", err)
		}
	})

	t.Run("role upsert", func(t *testing.T) {
		fx, _, res := demotedRootInFlight(t, nil,
			func(fx *rbacFixture, _ User, token string) <-chan attackGoResult {
				return attackGoRequest(t.Context(), http.MethodPut, fx.server.URL+"/api/roles/admin", token,
					`{"admin":"","capabilities":["*"]}`)
			})
		if res.status != http.StatusForbidden {
			t.Errorf("demoted root's queued role upsert status = %d, want 403: %s", res.status, res.body)
		}
		role, err := fx.env.store.GetRole(t.Context(), "admin")
		if err != nil {
			t.Fatalf("GetRole(admin): %v", err)
		}
		want := []string{"correlations:read", "search:read", "series:read", "users:read", "writer:write"}
		if role.Admin != "" || !slices.Equal(role.Capabilities, want) {
			t.Errorf("admin role after denied upsert = %+v, want admin=%q capabilities=%v", role, "", want)
		}
	})

	t.Run("role delete", func(t *testing.T) {
		fx, _, res := demotedRootInFlight(t,
			func(fx *rbacFixture, _ User) {
				mustUpsertRole(t, fx.env.store, "scratch", "admin", nil)
			},
			func(fx *rbacFixture, _ User, token string) <-chan attackGoResult {
				return attackGoRequest(t.Context(), http.MethodDelete, fx.server.URL+"/api/roles/scratch", token, "")
			})
		if res.status != http.StatusForbidden {
			t.Errorf("demoted root's queued role delete status = %d, want 403: %s", res.status, res.body)
		}
		if _, err := fx.env.store.GetRole(t.Context(), "scratch"); err != nil {
			t.Errorf("scratch role after denied delete: %v", err)
		}
	})
}

// TestDisabledRootInFlightRequestIsDenied pins the status half of the caller
// re-read: the middleware snapshot is still valid, but the locked row is now
// disabled, so the queued request must fail closed.
func TestDisabledRootInFlightRequestIsDenied(t *testing.T) {
	fx := openRBACFixture(t)
	ctx := t.Context()
	root2 := mustCreateUser(t, fx.env.store, CreateUserParams{
		Email: "root2@example.test", PasswordHash: mustHashPassword(t, "root2-secret"), Role: "admin",
	})
	token := fx.loginToken(t, root2.Email, "root2-secret")
	release := holdRoleTreeLock(t, fx.env.pool)

	disableCh := attackGoRequest(ctx, http.MethodPatch, fx.server.URL+"/api/users/"+root2.ID, fx.adminToken,
		mustJSON(t, UpdateUserRequest{Status: attackPtr("disabled")}))
	waitForAdvisoryWaiters(t, fx.env.pool, 1)
	selfCh := attackGoRequest(ctx, http.MethodPatch, fx.server.URL+"/api/users/"+root2.ID, token,
		mustJSON(t, UpdateUserRequest{Role: attackPtr("admin")}))
	waitForAdvisoryWaiters(t, fx.env.pool, 2)
	release()

	if res := awaitAttackResult(t, disableCh, "root disable"); res.status != http.StatusOK {
		t.Fatalf("root disable status = %d, want 200: %s", res.status, res.body)
	}
	res := awaitAttackResult(t, selfCh, "disabled root's queued request")
	if res.status != http.StatusForbidden {
		t.Errorf("disabled root's queued self PATCH status = %d, want 403: %s", res.status, res.body)
	}
	if after := storedUser(t, fx.env.store, root2.ID); after.Role != "admin" || after.Status != string(StatusDisabled) {
		t.Errorf("root2 after denied PATCH = role %q status %q, want disabled admin", after.Role, after.Status)
	}
}

// TestDeletedRootInFlightRequestIsDenied pins the missing-caller half of the
// caller re-read: a root whose row is deleted while the request waits has no
// authority when the transaction resumes.
func TestDeletedRootInFlightRequestIsDenied(t *testing.T) {
	fx := openRBACFixture(t)
	ctx := t.Context()
	root2 := mustCreateUser(t, fx.env.store, CreateUserParams{
		Email: "root2@example.test", PasswordHash: mustHashPassword(t, "root2-secret"), Role: "admin",
	})
	token := fx.loginToken(t, root2.Email, "root2-secret")
	release := holdRoleTreeLock(t, fx.env.pool)

	deleteCh := attackGoRequest(ctx, http.MethodDelete, fx.server.URL+"/api/users/"+root2.ID, fx.adminToken, "")
	waitForAdvisoryWaiters(t, fx.env.pool, 1)
	selfCh := attackGoRequest(ctx, http.MethodPatch, fx.server.URL+"/api/users/"+root2.ID, token,
		mustJSON(t, UpdateUserRequest{Role: attackPtr("admin")}))
	waitForAdvisoryWaiters(t, fx.env.pool, 2)
	release()

	if res := awaitAttackResult(t, deleteCh, "root delete"); res.status != http.StatusNoContent {
		t.Fatalf("root delete status = %d, want 204: %s", res.status, res.body)
	}
	res := awaitAttackResult(t, selfCh, "deleted root's queued request")
	if res.status != http.StatusForbidden {
		t.Errorf("deleted root's queued self PATCH status = %d, want 403: %s", res.status, res.body)
	}
	if _, err := fx.env.store.GetUser(ctx, root2.ID); !errors.Is(err, ErrUserNotFound) {
		t.Errorf("deleted root lookup error = %v, want %v", err, ErrUserNotFound)
	}
}

func insertRawBootstrapRoot(t *testing.T, env *testEnv, id, email string) {
	t.Helper()
	_, err := env.pool.Exec(t.Context(),
		`INSERT INTO users (id, email, role, status, bootstrap) VALUES ($1, $2, 'admin', 'active', true)`, id, email)
	if err != nil {
		t.Fatalf("insert raw armed bootstrap root %q: %v", email, err)
	}
}

// TestBootstrapAdminRepairsMultipleArmedBootstraps checks the repair path signs
// every armed bootstrap root admin away (disable + audit), creates the final
// root admin, and leaves the next boot clean and init idempotent.
func TestBootstrapAdminRepairsMultipleArmedBootstraps(t *testing.T) {
	env := openTestEnv(t)
	ctx := t.Context()
	legacy, created, err := bootstrapDeployer(ctx, env.store, "legacy@example.test:legacy-secret")
	if err != nil || !created || !legacy.Bootstrap {
		t.Fatalf("seed legacy armed bootstrap root: created=%v bootstrap=%v err=%v", created, legacy.Bootstrap, err)
	}
	insertRawBootstrapRoot(t, env, "u-armed-2", "armed2@example.test")

	final, changed, err := BootstrapAdmin(ctx, env.store, "final@example.test:final-secret")
	if err != nil {
		t.Fatalf("BootstrapAdmin repair: %v", err)
	}
	if !changed {
		t.Fatal("BootstrapAdmin repair changed = false, want true")
	}
	if final.Email != "final@example.test" || final.Role != "admin" || final.Status != string(StatusActive) || final.Bootstrap {
		t.Errorf("final root admin = %+v, want active bootstrap=false admin", final)
	}
	if err := password.Verify(final.PasswordHash, "final-secret"); err != nil {
		t.Errorf("final root password does not verify: %v", err)
	}
	assertBootstrapSignedAway(t, env, legacy.ID)
	assertBootstrapSignedAway(t, env, "u-armed-2")
	if active := storedUser(t, env.store, "u-armed-2"); active.Status != string(StatusDisabled) {
		t.Errorf("armed bootstrap root status = %q, want disabled", active.Status)
	}

	out, bootErr := BootBootstrapAdmin(ctx, env.store, "legacy@example.test:legacy-secret")
	if bootErr != nil {
		t.Errorf("BootBootstrapAdmin after repair: %v (out=%+v)", bootErr, out)
	}
	if out.Armed || out.Created || out.SignedAway {
		t.Errorf("boot outcome after repair = %+v, want a clean no-op", out)
	}

	// A later init must be an idempotent no-op: no extra admin and no reset.
	usersBefore := listUserIDs(t, env.store)
	again, changedAgain, err := BootstrapAdmin(ctx, env.store, "third@example.test:third-pass")
	if err != nil {
		t.Fatalf("BootstrapAdmin after repair: %v", err)
	}
	if changedAgain {
		t.Error("BootstrapAdmin after repair changed = true, want false")
	}
	if again.Role != "admin" {
		t.Errorf("BootstrapAdmin after repair returned role = %q, want admin", again.Role)
	}
	if got := listUserIDs(t, env.store); !slices.Equal(got, usersBefore) {
		t.Errorf("users after idempotent init = %v, want %v", got, usersBefore)
	}
	if kept := storedUser(t, env.store, final.ID); kept.PasswordHash != final.PasswordHash {
		t.Error("idempotent init reset the final root password")
	}
}

// TestBootstrapAdminRepairsByPromotingExistingEmail covers the repair when the
// requested spec email already belongs to a non-root account: promote it to the
// final root admin and sign the armed bootstrap away in the same change.
func TestBootstrapAdminRepairsByPromotingExistingEmail(t *testing.T) {
	env := openTestEnv(t)
	ctx := t.Context()
	legacy, created, err := bootstrapDeployer(ctx, env.store, "legacy@example.test:legacy-secret")
	if err != nil || !created || !legacy.Bootstrap {
		t.Fatalf("seed legacy armed bootstrap root: created=%v bootstrap=%v err=%v", created, legacy.Bootstrap, err)
	}
	mustUpsertRole(t, env.store, "viewer", "admin", []string{"series:read"})
	existing := mustCreateUser(t, env.store, CreateUserParams{
		Email: "promote@example.test", PasswordHash: mustHashPassword(t, "old-password"), Role: "viewer",
	})

	final, changed, err := BootstrapAdmin(ctx, env.store, "promote@example.test:new-password")
	if err != nil {
		t.Fatalf("BootstrapAdmin repair by promotion: %v", err)
	}
	if !changed {
		t.Fatal("BootstrapAdmin promotion repair changed = false, want true")
	}
	if final.ID != existing.ID || final.Role != "admin" || final.Status != string(StatusActive) || final.Bootstrap {
		t.Errorf("promoted final root = %+v, want %s as active bootstrap=false admin", final, existing.ID)
	}
	if err := password.Verify(final.PasswordHash, "new-password"); err != nil {
		t.Errorf("promoted final root password does not verify: %v", err)
	}
	assertBootstrapSignedAway(t, env, legacy.ID)
	if _, bootErr := BootBootstrapAdmin(ctx, env.store, "legacy@example.test:legacy-secret"); bootErr != nil {
		t.Errorf("BootBootstrapAdmin after promotion repair: %v", bootErr)
	}
}

// TestBootstrapAdminRepairsArmedBootstrapOwningSpecEmail covers re-running init
// with the same email as the legacy armed account: the account becomes the
// requested final root admin (bootstrap flag cleared, password reset, audited)
// instead of no-oping forever.
func TestBootstrapAdminRepairsArmedBootstrapOwningSpecEmail(t *testing.T) {
	env := openTestEnv(t)
	ctx := t.Context()
	legacy, created, err := bootstrapDeployer(ctx, env.store, "legacy@example.test:legacy-secret")
	if err != nil || !created || !legacy.Bootstrap {
		t.Fatalf("seed legacy armed bootstrap root: created=%v bootstrap=%v err=%v", created, legacy.Bootstrap, err)
	}

	final, changed, err := BootstrapAdmin(ctx, env.store, "legacy@example.test:new-secret")
	if err != nil {
		t.Fatalf("BootstrapAdmin same-email repair: %v", err)
	}
	if !changed {
		t.Fatal("BootstrapAdmin same-email repair changed = false, want true")
	}
	if final.ID != legacy.ID || final.Role != "admin" || final.Status != string(StatusActive) || final.Bootstrap {
		t.Errorf("same-email final root = %+v, want the legacy account as active bootstrap=false admin", final)
	}
	if err := password.Verify(final.PasswordHash, "new-secret"); err != nil {
		t.Errorf("same-email final root password does not verify: %v", err)
	}
	if kinds := eventKinds(listEvents(t, env.store, legacy.ID)); !slices.Contains(kinds, string(EventBootstrapFinalized)) {
		t.Errorf("same-email repair events = %v, want %s", kinds, EventBootstrapFinalized)
	}
	if slices.Contains(eventKinds(listEvents(t, env.store, legacy.ID)), string(EventBootstrapSignedAway)) {
		t.Error("same-email repair signed the requested final root away, want it active")
	}
	if _, bootErr := BootBootstrapAdmin(ctx, env.store, "legacy@example.test:new-secret"); bootErr != nil {
		t.Errorf("BootBootstrapAdmin after same-email repair: %v", bootErr)
	}
	again, changedAgain, err := BootstrapAdmin(ctx, env.store, "other@example.test:other-secret")
	if err != nil || changedAgain || again.ID != legacy.ID {
		t.Errorf("BootstrapAdmin after same-email repair = %s changed=%v err=%v, want no-op on %s",
			again.Email, changedAgain, err, legacy.Email)
	}
}

// TestBootstrapAdminKeepsNoOpWhenFinalRootExistsWithArmedBootstrap pins the
// idempotent no-op: a non-bootstrap active root admin alongside an armed
// bootstrap is not a repair state and BootstrapAdmin changes nothing.
func TestBootstrapAdminKeepsNoOpWhenFinalRootExistsWithArmedBootstrap(t *testing.T) {
	env, boot := armedBootstrapEnv(t)
	insertRawRootUser(t, env, "u-other-root", "other-root@example.test", string(StatusActive))
	before := listUserIDs(t, env.store)

	user, changed, err := BootstrapAdmin(t.Context(), env.store, "another@example.test:another-secret")
	if err != nil {
		t.Fatalf("BootstrapAdmin beside a final root: %v", err)
	}
	if changed {
		t.Error("BootstrapAdmin beside a final root changed = true, want false")
	}
	if user.Role != "admin" {
		t.Errorf("BootstrapAdmin beside a final root returned role = %q, want admin", user.Role)
	}
	if got := listUserIDs(t, env.store); !slices.Equal(got, before) {
		t.Errorf("users after no-op init = %v, want %v", got, before)
	}
	kept := storedUser(t, env.store, boot.ID)
	if kept.Status != string(StatusActive) || !kept.Bootstrap {
		t.Errorf("armed bootstrap changed by no-op init = status %q bootstrap %v, want active/true", kept.Status, kept.Bootstrap)
	}
}
