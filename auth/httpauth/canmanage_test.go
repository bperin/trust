package httpauth

import "testing"

// TestRoleSetCanManage pins the admin-tree authority matrix for the
// OpenZeppelin-style admin tree: root manages everything, an admin role
// manages its descendants, a holder never manages its own non-root role.
func TestRoleSetCanManage(t *testing.T) {
	t.Parallel()

	rs, err := NewRoleSet([]Role{
		{Name: "admin"},
		{Name: "operator", Admin: "admin"},
		{Name: "team-lead", Admin: "admin"},
		{Name: "viewer", Admin: "team-lead"},
		{Name: "intern", Admin: "viewer"},
	})
	if err != nil {
		t.Fatalf("NewRoleSet: %v", err)
	}

	cases := []struct {
		name           string
		caller, target string
		want           bool
	}{
		{"root manages root", "admin", "admin", true},
		{"root manages child", "admin", "team-lead", true},
		{"root manages deep", "admin", "intern", true},
		{"root manages operator", "admin", "operator", true},
		{"root manages unknown target", "admin", "not-in-set", true},
		{"team-lead manages viewer", "team-lead", "viewer", true},
		{"team-lead manages intern", "team-lead", "intern", true},
		{"team-lead cannot manage admin", "team-lead", "admin", false},
		{"team-lead cannot manage operator sibling", "team-lead", "operator", false},
		{"team-lead cannot manage itself", "team-lead", "team-lead", false},
		{"viewer manages intern", "viewer", "intern", true},
		{"viewer cannot manage team-lead", "viewer", "team-lead", false},
		{"viewer cannot manage itself", "viewer", "viewer", false},
		{"intern manages nobody", "intern", "intern", false},
		{"operator manages nobody", "operator", "viewer", false},
		{"operator cannot manage admin", "operator", "admin", false},
		{"unknown caller", "ghost", "viewer", false},
		{"empty caller", "", "viewer", false},
		{"empty target", "admin", "", false},
		{"unknown caller unknown target", "ghost", "ghost", false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			if got := rs.CanManage(tc.caller, tc.target); got != tc.want {
				t.Errorf("CanManage(%q, %q) = %v, want %v", tc.caller, tc.target, got, tc.want)
			}
		})
	}
}

// TestRoleSetCanManageNil pins the nil-receiver guard.
func TestRoleSetCanManageNil(t *testing.T) {
	t.Parallel()
	var rs *RoleSet
	if rs.CanManage("admin", "viewer") {
		t.Error("nil RoleSet.CanManage = true, want false")
	}
}
