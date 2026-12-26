package users

import (
	"errors"
	"net/http"
	"strings"
	"testing"
)

const (
	bootTestEmail    = "boot@example.test"
	bootTestPassword = "boot-secret"
	bootTestSpec     = bootTestEmail + ":" + bootTestPassword
)

func armedBootstrapEnv(t *testing.T) (*testEnv, User) {
	t.Helper()
	env := openTestEnv(t)
	out, err := BootBootstrapAdmin(t.Context(), env.store, bootTestSpec)
	if err != nil {
		t.Fatalf("first BootBootstrapAdmin: %v", err)
	}
	if !out.Created || !out.Armed || out.SignedAway {
		t.Fatalf("first boot outcome = %+v, want Created+Armed, not SignedAway", out)
	}
	admin, err := env.store.GetUser(t.Context(), out.ID)
	if err != nil {
		t.Fatalf("GetUser(%q): %v", out.ID, err)
	}
	if !admin.Bootstrap || admin.Role != "admin" || admin.Status != string(StatusActive) {
		t.Fatalf("bootstrap admin = %+v, want active bootstrap root admin", admin)
	}
	return env, admin
}

func insertRawRootUser(t *testing.T, env *testEnv, id, email, status string) {
	t.Helper()
	_, err := env.pool.Exec(t.Context(),
		`INSERT INTO users (id, email, role, status) VALUES ($1, $2, 'admin', $3)`, id, email, status)
	if err != nil {
		t.Fatalf("insert raw root user %q: %v", email, err)
	}
}

func assertBootstrapSignedAway(t *testing.T, env *testEnv, id string) User {
	t.Helper()
	user, err := env.store.GetUser(t.Context(), id)
	if err != nil {
		t.Fatalf("GetUser(%q): %v", id, err)
	}
	if user.Status != string(StatusDisabled) {
		t.Errorf("bootstrap admin status = %q, want disabled", user.Status)
	}
	if !user.Bootstrap {
		t.Error("signed-away bootstrap admin lost its bootstrap flag")
	}
	events := listEvents(t, env.store, id)
	if len(events) == 0 {
		t.Fatal("signed-away bootstrap admin has no audit events")
	}
	want := `{"from":"active","role":"admin","to":"disabled"}`
	assertEvent(t, events[len(events)-1], EventBootstrapSignedAway, BootstrapActor, want)
	return user
}

// TestBootBootstrapAdminFirstBootAllowed pins the deployer exception: the boot
// that creates the bootstrap admin may leave it armed.
func TestBootBootstrapAdminFirstBootAllowed(t *testing.T) {
	env := openTestEnv(t)
	out, err := BootBootstrapAdmin(t.Context(), env.store, bootTestSpec)
	if err != nil {
		t.Fatalf("BootBootstrapAdmin first boot: %v", err)
	}
	if !out.Created || !out.Armed || out.SignedAway || out.Email != bootTestEmail {
		t.Fatalf("first boot outcome = %+v, want Created+Armed for %s", out, bootTestEmail)
	}
	admin, err := env.store.GetUser(t.Context(), out.ID)
	if err != nil {
		t.Fatalf("GetUser(%q): %v", out.ID, err)
	}
	if !admin.Bootstrap || admin.Role != "admin" || admin.Status != string(StatusActive) {
		t.Errorf("bootstrap admin = %+v, want active bootstrap root admin", admin)
	}
}

// TestBootBootstrapAdminFailsWhenSoleBootstrapArmed pins the boot rule: once a
// bootstrap admin is still active and is the only active root admin, every
// later boot must fail with actionable guidance and change nothing.
func TestBootBootstrapAdminFailsWhenSoleBootstrapArmed(t *testing.T) {
	env, admin := armedBootstrapEnv(t)
	for _, spec := range []string{bootTestSpec, "other@example.test:other-secret", ""} {
		_, err := BootBootstrapAdmin(t.Context(), env.store, spec)
		if !errors.Is(err, ErrBootstrapStillArmed) {
			t.Errorf("BootBootstrapAdmin(%q) error = %v, want %v", spec, err, ErrBootstrapStillArmed)
			continue
		}
		if msg := err.Error(); !strings.Contains(msg, "still armed") || !strings.Contains(msg, "create another root admin") {
			t.Errorf("boot error %q lacks actionable sign-away guidance", msg)
		}
	}
	if users := listUserIDs(t, env.store); len(users) != 1 {
		t.Errorf("users after refused boots = %d, want 1 (no recreate)", len(users))
	}
	still := storedUser(t, env.store, admin.ID)
	if still.Status != string(StatusActive) || !still.Bootstrap {
		t.Errorf("bootstrap admin after refused boots = status %q bootstrap %v, want active/true", still.Status, still.Bootstrap)
	}
}

// TestBootBootstrapAdminLocksBootstrapWhenOtherRootExists covers an existing
// database where the armed bootstrap admin coexists with another active root
// admin: boot signs the bootstrap admin away, audits it, and is idempotent.
func TestBootBootstrapAdminLocksBootstrapWhenOtherRootExists(t *testing.T) {
	env, admin := armedBootstrapEnv(t)
	insertRawRootUser(t, env, "u-other-root", "other-root@example.test", string(StatusActive))
	out, err := BootBootstrapAdmin(t.Context(), env.store, bootTestSpec)
	if err != nil {
		t.Fatalf("BootBootstrapAdmin with second root: %v", err)
	}
	if !out.SignedAway || out.Armed {
		t.Errorf("boot outcome = %+v, want SignedAway, not Armed", out)
	}
	signed := assertBootstrapSignedAway(t, env, admin.ID)
	if signed.AuthVersion <= admin.AuthVersion {
		t.Errorf("bootstrap auth_version = %d, want > %d (token revocation)", signed.AuthVersion, admin.AuthVersion)
	}
	if other := storedUser(t, env.store, "u-other-root"); other.Status != string(StatusActive) {
		t.Errorf("other root status = %q, want active", other.Status)
	}
	assertBootIdempotent(t, env, admin.ID, signed.AuthVersion)
}

func assertBootIdempotent(t *testing.T, env *testEnv, adminID string, authVersion int32) {
	t.Helper()
	again, err := BootBootstrapAdmin(t.Context(), env.store, bootTestSpec)
	if err != nil {
		t.Fatalf("idempotent BootBootstrapAdmin: %v", err)
	}
	if again.SignedAway || again.Armed || again.Created {
		t.Errorf("idempotent boot outcome = %+v, want no-op", again)
	}
	if after := storedUser(t, env.store, adminID); after.AuthVersion != authVersion {
		t.Errorf("bootstrap auth_version changed on idempotent boot = %d, want %d", after.AuthVersion, authVersion)
	}
}

// TestAutoSignAwayOnCreatingSecondRoot is the immediate-promotion rule: the
// moment the bootstrap admin creates another active root admin, it is locked
// and its tokens stop working.
func TestAutoSignAwayOnCreatingSecondRoot(t *testing.T) {
	env, boot := armedBootstrapEnv(t)
	_, server := attackRestartAuth(t, env)
	bootToken := loginAttackToken(t, server.URL, bootTestEmail, bootTestPassword)
	created := doAuthRequest(t, http.MethodPost, server.URL+"/api/users", bootToken,
		mustJSON(t, CreateUserRequest{Email: "root2@example.test", Password: "root2-secret", Role: "admin"}))
	if created.Status != http.StatusCreated {
		t.Fatalf("bootstrap admin create root user status = %d, want 201: %s", created.Status, created.Body)
	}
	assertBootstrapSignedAway(t, env, boot.ID)
	if got := doAuthRequest(t, http.MethodGet, server.URL+"/api/auth/me", bootToken, "").Status; got != http.StatusForbidden {
		t.Errorf("signed-away bootstrap token on /api/auth/me status = %d, want 403", got)
	}
	root2Token := loginAttackToken(t, server.URL, "root2@example.test", "root2-secret")
	if got := doAuthRequest(t, http.MethodGet, server.URL+"/api/users", root2Token, "").Status; got != http.StatusOK {
		t.Errorf("new root admin GET /api/users status = %d, want 200", got)
	}
}

// TestAutoSignAwayOnRootPromotion covers the same rule for PATCH role=root.
func TestAutoSignAwayOnRootPromotion(t *testing.T) {
	env, boot := armedBootstrapEnv(t)
	mustUpsertRole(t, env.store, "viewer", "admin", []string{"series:read"})
	promoted := mustCreateUser(t, env.store, CreateUserParams{
		Email: "promote-me@example.test", PasswordHash: mustHashPassword(t, authTestPassword), Role: "viewer",
	})
	_, server := attackRestartAuth(t, env)
	bootToken := loginAttackToken(t, server.URL, bootTestEmail, bootTestPassword)
	res := doAuthRequest(t, http.MethodPatch, server.URL+"/api/users/"+promoted.ID, bootToken, `{"role":"admin"}`)
	if res.Status != http.StatusOK {
		t.Fatalf("bootstrap admin promote user status = %d, want 200: %s", res.Status, res.Body)
	}
	assertBootstrapSignedAway(t, env, boot.ID)
	updated := storedUser(t, env.store, promoted.ID)
	if updated.Role != "admin" || updated.Status != string(StatusActive) {
		t.Errorf("promoted user = role %q status %q, want admin/active", updated.Role, updated.Status)
	}
}

// TestAutoSignAwayOnActivatingDisabledRoot covers re-activating an already
// root-role account as another way to make a second active root admin.
func TestAutoSignAwayOnActivatingDisabledRoot(t *testing.T) {
	env, boot := armedBootstrapEnv(t)
	insertRawRootUser(t, env, "u-disabled-root", "disabled-root@example.test", string(StatusDisabled))
	_, server := attackRestartAuth(t, env)
	bootToken := loginAttackToken(t, server.URL, bootTestEmail, bootTestPassword)
	res := doAuthRequest(t, http.MethodPatch, server.URL+"/api/users/u-disabled-root", bootToken, `{"status":"active"}`)
	if res.Status != http.StatusOK {
		t.Fatalf("bootstrap admin activate disabled root status = %d, want 200: %s", res.Status, res.Body)
	}
	assertBootstrapSignedAway(t, env, boot.ID)
	if got := storedUser(t, env.store, "u-disabled-root"); got.Status != string(StatusActive) {
		t.Errorf("activated root status = %q, want active", got.Status)
	}
}

// TestBootstrapAdminDoesNotReArm proves no re-arm: after sign-away, repeating
// BootstrapAdmin with the old or a new email changes nothing, and the immutable
// bootstrap account cannot be re-activated through the store.
func TestBootstrapAdminDoesNotReArm(t *testing.T) {
	env, boot := armedBootstrapEnv(t)
	insertRawRootUser(t, env, "u-other-root", "other-root@example.test", string(StatusActive))
	out, err := BootBootstrapAdmin(t.Context(), env.store, bootTestSpec)
	if err != nil {
		t.Fatalf("BootBootstrapAdmin with second root: %v", err)
	}
	if !out.SignedAway || out.Armed {
		t.Fatalf("boot outcome = %+v, want SignedAway, not Armed", out)
	}
	signed := assertBootstrapSignedAway(t, env, boot.ID)
	before := len(listUserIDs(t, env.store))
	assertBootstrapRerunNoop(t, env, boot.ID, signed.PasswordHash, before)
	assertBootstrapThirdSpecNoop(t, env, before)
}

func assertBootstrapRerunNoop(t *testing.T, env *testEnv, bootID, passwordHash string, usersBefore int) {
	t.Helper()
	again, changed, err := BootstrapAdmin(t.Context(), env.store, bootTestEmail+":new-password")
	if err != nil {
		t.Fatalf("BootstrapAdmin after sign-away: %v", err)
	}
	if changed {
		t.Error("BootstrapAdmin changed = true after sign-away, want false (must not re-arm)")
	}
	if again.Role != "admin" {
		t.Errorf("BootstrapAdmin returned role = %q, want existing root", again.Role)
	}
	if got := len(listUserIDs(t, env.store)); got != usersBefore {
		t.Errorf("users after re-run = %d, want %d", got, usersBefore)
	}
	after := storedUser(t, env.store, bootID)
	if after.Status != string(StatusDisabled) || !after.Bootstrap || after.PasswordHash != passwordHash {
		t.Errorf("bootstrap admin after re-run = status %q bootstrap %v, want disabled/true and unchanged password",
			after.Status, after.Bootstrap)
	}
	if _, err := env.store.UpdateUserStatus(t.Context(), bootID, StatusActive, "u-other-root"); !errors.Is(err, ErrBootstrapReactivation) {
		t.Errorf("UpdateUserStatus(active) error = %v, want %v", err, ErrBootstrapReactivation)
	}
}

func assertBootstrapThirdSpecNoop(t *testing.T, env *testEnv, usersBefore int) {
	t.Helper()
	third, changed, err := BootstrapAdmin(t.Context(), env.store, "third@example.test:third-pass")
	if err != nil || changed {
		t.Errorf("BootstrapAdmin(third) = changed %v err %v, want no-op", changed, err)
	}
	if third.Role != "admin" {
		t.Errorf("BootstrapAdmin(third) role = %q, want existing root", third.Role)
	}
	if got := len(listUserIDs(t, env.store)); got != usersBefore {
		t.Errorf("users after third bootstrap spec = %d, want %d", got, usersBefore)
	}
}

// TestBootstrapAdminCannotBeReactivatedViaAPI pins the HTTP surface of the
// no-re-arm rule: a root admin PATCHing the signed-away bootstrap account back
// to active gets 409 and the account stays disabled with its flag intact.
func TestBootstrapAdminCannotBeReactivatedViaAPI(t *testing.T) {
	env, boot := armedBootstrapEnv(t)
	_, server := attackRestartAuth(t, env)
	bootToken := loginAttackToken(t, server.URL, bootTestEmail, bootTestPassword)
	created := doAuthRequest(t, http.MethodPost, server.URL+"/api/users", bootToken,
		mustJSON(t, CreateUserRequest{Email: "root2@example.test", Password: "root2-secret", Role: "admin"}))
	if created.Status != http.StatusCreated {
		t.Fatalf("create second root status = %d, want 201: %s", created.Status, created.Body)
	}
	root2Token := loginAttackToken(t, server.URL, "root2@example.test", "root2-secret")
	res := doAuthRequest(t, http.MethodPatch, server.URL+"/api/users/"+boot.ID, root2Token, `{"status":"active"}`)
	if res.Status != http.StatusConflict {
		t.Fatalf("PATCH reactivate bootstrap status = %d, want 409: %s", res.Status, res.Body)
	}
	if !strings.Contains(string(res.Body), "bootstrap admin cannot be re-activated") {
		t.Errorf("reactivation error body = %s, want bootstrap re-activation message", res.Body)
	}
	after := assertBootstrapSignedAway(t, env, boot.ID)
	if after.Role != "admin" {
		t.Errorf("bootstrap admin role = %q, want unchanged admin", after.Role)
	}
}
