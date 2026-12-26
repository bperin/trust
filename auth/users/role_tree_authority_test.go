package users

import (
	"net/http"
	"testing"
)

// TestCanManageMatrix pins the role-admin tree rule: a caller manages a
// non-root role when it holds that role's admin parent, or an ancestor of that
// parent; only the root holder manages the root role; a holder never manages
// its own non-root role. The root holder also passes unknown target names so
// the handlers can let the store report 404, but no caller manages the empty
// target name.
func TestCanManageMatrix(t *testing.T) {
	env := openTestEnv(t)
	store := env.store
	mustUpsertRole(t, store, "team-lead", "admin", []string{"series:read"})
	mustUpsertRole(t, store, "viewer", "team-lead", []string{"series:read"})
	mustUpsertRole(t, store, "intern", "viewer", []string{"series:read"})
	mustUpsertRole(t, store, "operator", "admin", nil)
	auth, err := NewAuth(t.Context(), store, testAuthConfig())
	if err != nil {
		t.Fatalf("NewAuth: %v", err)
	}
	cases := []struct {
		caller string
		target string
		want   bool
	}{
		{"admin", "admin", true},
		{"admin", "team-lead", true},
		{"admin", "viewer", true},
		{"admin", "intern", true},
		{"admin", "operator", true},
		{"admin", "ghost", true},
		{"admin", "", false},
		{"team-lead", "admin", false},
		{"team-lead", "team-lead", false},
		{"team-lead", "viewer", true},
		{"team-lead", "intern", true},
		{"team-lead", "operator", false},
		{"team-lead", "ghost", false},
		{"team-lead", "", false},
		{"viewer", "admin", false},
		{"viewer", "team-lead", false},
		{"viewer", "viewer", false},
		{"viewer", "intern", true},
		{"viewer", "operator", false},
		{"viewer", "ghost", false},
		{"intern", "admin", false},
		{"intern", "team-lead", false},
		{"intern", "viewer", false},
		{"intern", "intern", false},
		{"operator", "admin", false},
		{"operator", "team-lead", false},
		{"operator", "viewer", false},
		{"operator", "operator", false},
		{"operator", "ghost", false},
		{"ghost", "admin", false},
		{"ghost", "viewer", false},
		{"", "admin", false},
	}
	for _, tc := range cases {
		if got := auth.CanManage(tc.caller, tc.target); got != tc.want {
			t.Errorf("CanManage(%q, %q) = %v, want %v", tc.caller, tc.target, got, tc.want)
		}
	}
	if (&Auth{}).CanManage("admin", "admin") {
		t.Error("CanManage on an auth without a role snapshot = true, want false")
	}
}

// TestRoleTreeDelegation proves the delegated tree: admin creates team-lead and
// re-parents viewer under it; a team-lead user can then manage viewer (user
// fields and the viewer role) but cannot touch admin, root creation, its own
// role, or re-parent viewer outside its subtree.
func TestRoleTreeDelegation(t *testing.T) {
	fx := openRBACFixture(t)
	fx.mustRequest(t, http.MethodPut, "/api/roles/team-lead", fx.adminToken,
		mustJSON(t, UpsertRoleRequest{Admin: "admin", Capabilities: []string{"series:read", "users:read"}}), http.StatusOK)

	_, first := attackRestartAuth(t, fx.env)
	adminToken := loginAttackToken(t, first.URL, fx.admin.Email, authTestPassword)
	reparent := doAuthRequest(t, http.MethodPut, first.URL+"/api/roles/viewer", adminToken,
		mustJSON(t, UpsertRoleRequest{Admin: "team-lead", Capabilities: []string{"series:read"}}))
	if reparent.Status != http.StatusOK {
		t.Fatalf("admin re-parent viewer status = %d, want 200: %s", reparent.Status, reparent.Body)
	}

	_, second := attackRestartAuth(t, fx.env)
	created := doAuthRequest(t, http.MethodPost, second.URL+"/api/users", adminToken,
		mustJSON(t, CreateUserRequest{Email: "lead@example.test", Password: "lead-secret", Role: "team-lead"}))
	if created.Status != http.StatusCreated {
		t.Fatalf("admin create team-lead user status = %d, want 201: %s", created.Status, created.Body)
	}
	lead := decodeUserResponse(t, created)
	leadToken := loginAttackToken(t, second.URL, "lead@example.test", "lead-secret")

	assertTeamLeadManagesViewer(t, second.URL, leadToken, fx.viewer.ID)
	assertTeamLeadCannotEscapeTree(t, second.URL, leadToken, lead, fx.admin.ID, fx.viewer.ID)
}

func assertTeamLeadManagesViewer(t *testing.T, baseURL, token, viewerID string) {
	t.Helper()
	rename := doAuthRequest(t, http.MethodPatch, baseURL+"/api/users/"+viewerID, token,
		mustJSON(t, UpdateUserRequest{DisplayName: attackPtr("Managed By Team Lead")}))
	if rename.Status != http.StatusOK {
		t.Fatalf("team-lead PATCH viewer display name status = %d, want 200: %s", rename.Status, rename.Body)
	}
	if got := decodeUserResponse(t, rename).DisplayName; got != "Managed By Team Lead" {
		t.Errorf("team-lead renamed viewer to %q, want Managed By Team Lead", got)
	}
	disable := doAuthRequest(t, http.MethodPatch, baseURL+"/api/users/"+viewerID, token, `{"status":"disabled"}`)
	if disable.Status != http.StatusOK {
		t.Fatalf("team-lead disable viewer status = %d, want 200: %s", disable.Status, disable.Body)
	}
	enable := doAuthRequest(t, http.MethodPatch, baseURL+"/api/users/"+viewerID, token, `{"status":"active"}`)
	if enable.Status != http.StatusOK {
		t.Fatalf("team-lead re-enable viewer status = %d, want 200: %s", enable.Status, enable.Body)
	}
	edit := doAuthRequest(t, http.MethodPut, baseURL+"/api/roles/viewer", token,
		mustJSON(t, UpsertRoleRequest{Admin: "team-lead", Capabilities: []string{"series:read", "users:read"}}))
	if edit.Status != http.StatusOK {
		t.Fatalf("team-lead PUT viewer role status = %d, want 200: %s", edit.Status, edit.Body)
	}
	child := doAuthRequest(t, http.MethodPut, baseURL+"/api/roles/lead-child", token,
		mustJSON(t, UpsertRoleRequest{Admin: "team-lead", Capabilities: []string{}}))
	if child.Status != http.StatusOK {
		t.Fatalf("team-lead PUT child role status = %d, want 200 (parent == caller): %s", child.Status, child.Body)
	}
}

func assertTeamLeadCannotEscapeTree(t *testing.T, baseURL, token string, lead AdminUserView, adminID, viewerID string) {
	t.Helper()
	cases := []struct {
		name   string
		method string
		path   string
		body   string
	}{
		{"promote viewer user to root", http.MethodPatch, "/api/users/" + viewerID, `{"role":"admin"}`},
		{"demote admin user", http.MethodPatch, "/api/users/" + adminID, `{"role":"viewer"}`},
		{"disable admin user", http.MethodPatch, "/api/users/" + adminID, `{"status":"disabled"}`},
		{"delete admin user", http.MethodDelete, "/api/users/" + adminID, ""},
		{"create root user", http.MethodPost, "/api/users", `{"email":"lead-root@example.test","password":"pw","role":"admin"}`},
		{"patch own user", http.MethodPatch, "/api/users/" + lead.ID, `{"displayName":"Lead Edited Self"}`},
		{"delete own user", http.MethodDelete, "/api/users/" + lead.ID, ""},
		{"edit own role", http.MethodPut, "/api/roles/team-lead", `{"admin":"admin","capabilities":["*"]}`},
		{"delete own role", http.MethodDelete, "/api/roles/team-lead", ""},
		{"edit root role", http.MethodPut, "/api/roles/admin", `{"admin":"","capabilities":["*"]}`},
		{"delete root role", http.MethodDelete, "/api/roles/admin", ""},
		{"re-parent viewer under admin", http.MethodPut, "/api/roles/viewer", `{"admin":"admin","capabilities":["series:read"]}`},
		{"create role under admin", http.MethodPut, "/api/roles/lead-made", `{"admin":"admin","capabilities":[]}`},
		{"create second root role", http.MethodPut, "/api/roles/root2", `{"admin":"","capabilities":[]}`},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			res := doAuthRequest(t, tc.method, baseURL+tc.path, token, tc.body)
			if got := res.Status; got != http.StatusForbidden {
				t.Fatalf("%s %s status = %d, want 403: %s", tc.method, tc.path, got, res.Body)
			}
			assertChallenge(t, res, false)
		})
	}
}
