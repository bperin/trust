package users

import (
	"net/http"
	"slices"
	"strings"
	"testing"
)

// delegationAttackFixture extends the shared RBAC fixture with a zero-capability
// team-lead role that administers the existing viewer role. Delegation gives it
// tree authority over viewer (and viewer's holders) and nothing else.
type delegationAttackFixture struct {
	*rbacFixture
	lead      AdminUserView
	leadToken string
}

const (
	delegationLeadEmail    = "team-lead@example.test"
	delegationLeadPassword = "team-lead-secret"
)

func openDelegationAttackFixture(t *testing.T) *delegationAttackFixture {
	t.Helper()
	fx := openRBACFixture(t)
	// team-lead deliberately holds NO capabilities. Its only power is admin-tree
	// authority over viewer: viewer.admin = team-lead.
	fx.mustRequest(t, http.MethodPut, "/api/roles/team-lead", fx.adminToken,
		mustJSON(t, UpsertRoleRequest{Admin: "admin", Capabilities: []string{}}), http.StatusOK)
	fx.mustRequest(t, http.MethodPut, "/api/roles/viewer", fx.adminToken,
		mustJSON(t, UpsertRoleRequest{Admin: "team-lead", Capabilities: []string{"series:read"}}), http.StatusOK)
	created := fx.mustRequest(t, http.MethodPost, "/api/users", fx.adminToken,
		mustJSON(t, CreateUserRequest{Email: delegationLeadEmail, Password: delegationLeadPassword, Role: "team-lead"}), http.StatusCreated)
	lead := decodeUserResponse(t, created)
	leadToken := fx.loginToken(t, delegationLeadEmail, delegationLeadPassword)
	return &delegationAttackFixture{rbacFixture: fx, lead: lead, leadToken: leadToken}
}

// TestDelegatedManagerCannotGrantCapabilitiesItDoesNotHold is a FINDING test
// (High). Role authoring checks the admin tree only: authorizeRoleUpsert never
// compares the requested capabilities with the caller's own capability set. A
// zero-capability team-lead that administers viewer can therefore
//
//	PUT /api/roles/viewer {"admin":"team-lead","capabilities":["*"]}
//
// and create a child role carrying users:read / writer:write, then assign the
// role to a fresh account it controls. Capabilities are live-reloaded, so that
// account can read /api/users and /api/roles and POST /api/write even though
// its manager holds none of those scopes. Management authority itself stays
// with the tree (see the impact assertions), so this is capability escalation,
// not tree escape.
func TestDelegatedManagerCannotGrantCapabilitiesItDoesNotHold(t *testing.T) {
	fx := openDelegationAttackFixture(t)

	attempts := []struct {
		name string
		path string
		body string
	}{
		{"grant users:read to managed viewer role", "/api/roles/viewer", `{"admin":"team-lead","capabilities":["users:read"]}`},
		{"grant wildcard to managed viewer role", "/api/roles/viewer", `{"admin":"team-lead","capabilities":["*"]}`},
		{"create child role carrying writer:write", "/api/roles/lead-writer", `{"admin":"team-lead","capabilities":["writer:write"]}`},
	}
	escalated := false
	for _, tc := range attempts {
		res := fx.request(t, http.MethodPut, tc.path, fx.leadToken, tc.body)
		if res.Status == http.StatusForbidden {
			continue
		}
		escalated = true
		t.Errorf("FINDING (High): zero-capability team-lead PUT %s (%s) status = %d, want 403: %s",
			tc.path, tc.name, res.Status, res.Body)
	}
	if !escalated {
		return
	}
	assertDelegatedCapabilityEscalationImpact(t, fx)
}

// assertDelegatedCapabilityEscalationImpact shows the blast radius once the
// manager has minted the wildcard and writer roles: a fresh account in the
// managed subtree reads every admin-protected read endpoint and invokes the
// writer:write endpoint, while still holding zero tree authority.
func assertDelegatedCapabilityEscalationImpact(t *testing.T, fx *delegationAttackFixture) {
	t.Helper()
	minted := decodeUserResponse(t, fx.mustRequest(t, http.MethodPost, "/api/users", fx.leadToken,
		mustJSON(t, CreateUserRequest{Email: "minted-wild@example.test", Password: "minted-secret", Role: "viewer"}), http.StatusCreated))
	mintedToken := fx.loginToken(t, minted.Email, "minted-secret")

	for _, path := range []string{"/api/users", "/api/roles", "/api/series", "/api/correlations", "/api/search?q=test"} {
		res := fx.request(t, http.MethodGet, path, mintedToken, "")
		if got := res.Status; got != http.StatusOK {
			t.Errorf("wildcard account GET %s status = %d, want 200: %s", path, got, res.Body)
		}
	}
	usersRes := fx.request(t, http.MethodGet, "/api/users", mintedToken, "")
	if !strings.Contains(string(usersRes.Body), fx.admin.Email) {
		t.Errorf("wildcard account could not read the root admin record from /api/users: %s", usersRes.Body)
	}
	writeRes := fx.request(t, http.MethodPost, "/api/write", mintedToken, mustJSON(t, testWriteRequest{Premise: "minted writer scope"}))
	if got := writeRes.Status; got != http.StatusOK {
		t.Errorf("wildcard account POST /api/write status = %d, want 200: %s", got, writeRes.Body)
	}

	// The child role carries writer:write directly and grants it to its holder.
	writer := decodeUserResponse(t, fx.mustRequest(t, http.MethodPost, "/api/users", fx.leadToken,
		mustJSON(t, CreateUserRequest{Email: "minted-writer@example.test", Password: "minted-secret", Role: "lead-writer"}), http.StatusCreated))
	writerToken := fx.loginToken(t, writer.Email, "minted-secret")
	if got := fx.request(t, http.MethodPost, "/api/write", writerToken, mustJSON(t, testWriteRequest{Premise: "child writer scope"})).Status; got != http.StatusOK {
		t.Errorf("child-role writer POST /api/write status = %d, want 200", got)
	}

	// Blast-radius bound: the minted capabilities still do not grant management.
	for _, tc := range []struct {
		name   string
		method string
		path   string
		body   string
	}{
		{"edit root role", http.MethodPut, "/api/roles/admin", `{"admin":"","capabilities":[]}`},
		{"patch the root admin", http.MethodPatch, "/api/users/" + fx.admin.ID, `{"displayName":"Defaced"}`},
		{"patch own role holder", http.MethodPatch, "/api/users/" + minted.ID, `{"displayName":"Self Edited"}`},
	} {
		if got := fx.request(t, tc.method, tc.path, mintedToken, tc.body).Status; got != http.StatusForbidden {
			t.Errorf("wildcard account %s status = %d, want 403 (capabilities must not grant tree authority)", tc.name, got)
		}
	}
}

// TestRoleTreeShadowNamesCannotEscapeDelegation pins the distinct-name and
// root-only boundaries around CanManage. Whitespace/case variants of the root
// name cannot shadow it, a non-root role named "Admin" does not become root,
// and root itself cannot mint a second root.
func TestRoleTreeShadowNamesCannotEscapeDelegation(t *testing.T) {
	fx := openDelegationAttackFixture(t)
	before := roleShapes(t, fx.env.store)

	denied := []struct {
		name   string
		method string
		path   string
		body   string
	}{
		{"trimmed root name via %20admin", http.MethodPut, "/api/roles/%20admin", `{"admin":"team-lead","capabilities":["*"]}`},
		{"trailing-space root name via admin%20", http.MethodPut, "/api/roles/admin%20", `{"admin":"team-lead","capabilities":["*"]}`},
		{"re-parent viewer under root", http.MethodPut, "/api/roles/viewer", `{"admin":"admin","capabilities":["series:read"]}`},
		{"create child under root", http.MethodPut, "/api/roles/lead-child", `{"admin":"admin","capabilities":[]}`},
		{"create a case-variant second root", http.MethodPut, "/api/roles/Admin", `{"admin":"","capabilities":[]}`},
		{"edit own team-lead role", http.MethodPut, "/api/roles/team-lead", `{"admin":"team-lead","capabilities":["*"]}`},
		{"delete own team-lead role", http.MethodDelete, "/api/roles/team-lead", ""},
		{"edit root role", http.MethodPut, "/api/roles/admin", `{"admin":"team-lead","capabilities":[]}`},
		{"delete root role", http.MethodDelete, "/api/roles/admin", ""},
		{"create root admin user", http.MethodPost, "/api/users", `{"email":"lead-root@example.test","password":"lead-made-pw","role":"admin"}`},
		{"patch root admin user", http.MethodPatch, "/api/users/" + fx.admin.ID, `{"displayName":"Defaced"}`},
		{"delete root admin user", http.MethodDelete, "/api/users/" + fx.admin.ID, ""},
	}
	for _, tc := range denied {
		t.Run(tc.name, func(t *testing.T) {
			res := fx.request(t, tc.method, tc.path, fx.leadToken, tc.body)
			if got := res.Status; got != http.StatusForbidden {
				t.Fatalf("%s %s status = %d, want 403: %s", tc.method, tc.path, got, res.Body)
			}
			assertChallenge(t, res, false)
			attackAssertNoSecretLeak(t, res, "test-jwt-secret", authTestPassword, fx.admin.PasswordHash, fx.leadToken)
		})
	}
	if got := roleShapes(t, fx.env.store); !slices.Equal(got, before) {
		t.Errorf("roles changed after forbidden shadow attempts = %v, want %v", got, before)
	}

	// A distinct case-variant role "Admin" is harmless: it is a child of
	// team-lead and its holder has no authority over root or siblings. The
	// manager must hold the wildcard itself to delegate it under the
	// capability-subset rule.
	fx.mustRequest(t, http.MethodPut, "/api/roles/team-lead", fx.adminToken,
		`{"admin":"admin","capabilities":["*"]}`, http.StatusOK)
	fx.mustRequest(t, http.MethodPut, "/api/roles/Admin", fx.leadToken,
		`{"admin":"team-lead","capabilities":["*"]}`, http.StatusOK)
	shadow := decodeUserResponse(t, fx.mustRequest(t, http.MethodPost, "/api/users", fx.leadToken,
		mustJSON(t, CreateUserRequest{Email: "shadow-admin@example.test", Password: "shadow-secret", Role: "Admin"}), http.StatusCreated))
	shadowToken := fx.loginToken(t, shadow.Email, "shadow-secret")
	if fx.auth.CanManage("Admin", "admin") || fx.auth.CanManage("Admin", "viewer") {
		t.Errorf("case-variant role Admin got tree authority: CanManage(Admin, admin)=%v CanManage(Admin, viewer)=%v",
			fx.auth.CanManage("Admin", "admin"), fx.auth.CanManage("Admin", "viewer"))
	}
	for _, tc := range []struct {
		name   string
		method string
		path   string
		body   string
	}{
		{"shadow edits root role", http.MethodPut, "/api/roles/admin", `{"admin":"","capabilities":[]}`},
		{"shadow edits viewer sibling", http.MethodPut, "/api/roles/viewer", `{"admin":"Admin","capabilities":[]}`},
		{"shadow patches root admin", http.MethodPatch, "/api/users/" + fx.admin.ID, `{"displayName":"Defaced"}`},
	} {
		if got := fx.request(t, tc.method, tc.path, shadowToken, tc.body).Status; got != http.StatusForbidden {
			t.Errorf("shadow Admin user %s status = %d, want 403", tc.name, got)
		}
	}

	// Even the real root cannot create a second root or a case-variant root.
	rootDenied := []struct {
		name string
		path string
		body string
		want int
	}{
		{"root creates root2 with empty parent", "/api/roles/root2", `{"admin":"","capabilities":["*"]}`, http.StatusForbidden},
		{"root creates uppercase ADMIN with empty parent", "/api/roles/ADMIN", `{"admin":"","capabilities":[]}`, http.StatusForbidden},
	}
	for _, tc := range rootDenied {
		res := fx.request(t, http.MethodPut, tc.path, fx.adminToken, tc.body)
		if got := res.Status; got != tc.want {
			t.Errorf("root %s status = %d, want %d: %s", tc.name, got, tc.want, res.Body)
		}
	}
	// Pointing the root's admin at "Admin" would close a cycle, not rename root.
	if got := fx.request(t, http.MethodPut, "/api/roles/admin", fx.adminToken, `{"admin":"Admin","capabilities":[]}`).Status; got != http.StatusBadRequest {
		t.Errorf("root re-parent under case-variant child status = %d, want 400", got)
	}
}

// TestUnknownRoleTargetsNeverAuthorize checks the root-only CanManage special
// case: root passes requireManage for a non-empty unknown target so the store
// can answer 404, but every unknown role name is still rejected by the store
// (no user is created / re-roled, no orphan parent is stored) and no non-root
// caller gets past the tree check with an unknown target.
func TestUnknownRoleTargetsNeverAuthorize(t *testing.T) {
	fx := openDelegationAttackFixture(t)
	before := roleShapes(t, fx.env.store)
	beforeUsers, err := fx.env.store.ListUsers(t.Context())
	if err != nil {
		t.Fatalf("ListUsers: %v", err)
	}

	rootCases := []struct {
		name       string
		method     string
		path       string
		body       string
		wantStatus int
	}{
		{"root creates user in unknown role", http.MethodPost, "/api/users",
			`{"email":"ghost-role@example.test","password":"ghost-secret","role":"ghost"}`, http.StatusNotFound},
		{"root patches user to unknown role", http.MethodPatch, "/api/users/" + fx.viewer.ID,
			`{"role":"ghost"}`, http.StatusNotFound},
		{"root creates role with unknown admin", http.MethodPut, "/api/roles/ghost-child",
			`{"admin":"ghost","capabilities":[]}`, http.StatusBadRequest},
		{"root deletes unknown role", http.MethodDelete, "/api/roles/ghost", "", http.StatusNotFound},
	}
	for _, tc := range rootCases {
		res := fx.request(t, tc.method, tc.path, fx.adminToken, tc.body)
		if got := res.Status; got != tc.wantStatus {
			t.Errorf("root %s status = %d, want %d: %s", tc.name, got, tc.wantStatus, res.Body)
		}
	}

	leadCases := []struct {
		name   string
		method string
		path   string
		body   string
	}{
		{"manager creates role with unknown admin", http.MethodPut, "/api/roles/ghost-child", `{"admin":"ghost","capabilities":[]}`},
		{"manager creates user in unknown role", http.MethodPost, "/api/users", `{"email":"ghost-role@example.test","password":"ghost-secret","role":"ghost"}`},
		{"manager patches user to unknown role", http.MethodPatch, "/api/users/" + fx.viewer.ID, `{"role":"ghost"}`},
		{"manager deletes unknown role", http.MethodDelete, "/api/roles/ghost", ""},
	}
	for _, tc := range leadCases {
		if got := fx.request(t, tc.method, tc.path, fx.leadToken, tc.body).Status; got != http.StatusForbidden {
			t.Errorf("team-lead %s status = %d, want 403", tc.name, got)
		}
	}

	if got := roleShapes(t, fx.env.store); !slices.Equal(got, before) {
		t.Errorf("roles changed by unknown-target attempts = %v, want %v", got, before)
	}
	afterUsers, err := fx.env.store.ListUsers(t.Context())
	if err != nil {
		t.Fatalf("ListUsers after: %v", err)
	}
	if len(afterUsers) != len(beforeUsers) {
		t.Errorf("user count after unknown-role attempts = %d, want %d", len(afterUsers), len(beforeUsers))
	}
}
