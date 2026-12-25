package httpauth

import (
	"errors"
	"reflect"
	"testing"
	"time"

	"github.com/bperin/trust/authority"
	"github.com/bperin/trust/delegation"
	"github.com/bperin/trust/signature"
)

func compileTestRoles(t *testing.T) *RoleSet {
	t.Helper()
	roles, err := NewRoleSet([]Role{
		{Name: "admin", Capabilities: []string{"users:read", "users:write"}},
		{Name: "viewer", Admin: "admin", Capabilities: []string{"series:read"}},
		{Name: "writer", Admin: "viewer", Capabilities: []string{"series:write", "writer:write"}},
		{Name: "curator", Admin: "writer", Capabilities: []string{"search:read", "series:write"}},
		{Name: "auditor", Admin: "curator", Capabilities: []string{"audit:read"}},
		{Name: "reviewer", Admin: "auditor", Capabilities: []string{"review:read"}},
		{Name: "series-wild", Admin: "admin", Capabilities: []string{"series:*"}},
		{Name: "all-wild", Admin: "admin", Capabilities: []string{"*"}},
		{Name: "payments-wild", Admin: "admin", Capabilities: []string{"payments:*"}},
		{Name: "unlisted", Admin: "admin", Capabilities: []string{"vault:open"}},
		{Name: "bare", Admin: "admin", Capabilities: []string{"series"}},
		{Name: "empty-ns", Admin: "admin", Capabilities: []string{":read"}},
		{Name: "empty-name", Admin: "admin", Capabilities: []string{"series:"}},
		{Name: "empty-ns-wild", Admin: "admin", Capabilities: []string{":*"}},
		{Name: "multiple", Admin: "admin", Capabilities: []string{"zeta:read", "alpha:zeta", "beta:alpha", "alpha:beta", "alpha:beta"}},
		{Name: "empty", Admin: "admin", Capabilities: nil},
	})
	if err != nil {
		t.Fatalf("NewRoleSet: %v", err)
	}
	return roles
}

func compileTestCatalog() CapabilityCatalog {
	return CapabilityCatalog{
		{Namespace: "audit", Name: "read"}:     {},
		{Namespace: "series", Name: "publish"}: {},
		{Namespace: "series", Name: "read"}:    {},
		{Namespace: "series", Name: "write"}:   {},
		{Namespace: "writer", Name: "write"}:   {},
	}
}

func compileTestGrant() authority.Authority {
	return authority.Authority{
		Subject:      "did:example:alice",
		Parent:       compileStringPtr("bafy-parent"),
		Capabilities: []authority.Capability{{Namespace: "stale", Name: "grant"}},
		Scope: authority.Scope{
			Resources: []string{"series:1", "series:2"},
			Actions:   []string{"read"},
		},
		Validity: authority.Validity{
			NotBefore: time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC),
			NotAfter:  time.Date(2027, 1, 1, 0, 0, 0, 0, time.UTC),
		},
		DelegationConstraints: authority.DelegationConstraints{MaxDepth: compileIntPtr(2)},
		Status:                authority.StatusActive,
		Proof: authority.Proof{
			Algorithm: signature.AlgorithmEdDSA,
			KeyID:     "key-1",
			Signature: []byte{0xde, 0xad, 0xbe, 0xef},
		},
	}
}

func compileWant(caps []authority.Capability) authority.Authority {
	grant := compileTestGrant()
	grant.Capabilities = caps
	grant.Proof = authority.Proof{}
	return grant
}

func compileStringPtr(v string) *string { return &v }

func compileIntPtr(v int) *int { return &v }

func TestCompileAuthority(t *testing.T) {
	t.Parallel()

	roles := compileTestRoles(t)
	catalog := compileTestCatalog()
	emptyScope := authority.Scope{}

	tests := []struct {
		name      string
		roleNames []string
		catalog   CapabilityCatalog
		scope     *authority.Scope
		nilRoles  bool
		want      authority.Authority
		wantErr   error
	}{
		{
			name:      "union of explicit role capabilities",
			roleNames: []string{"viewer", "writer"},
			want: compileWant([]authority.Capability{
				{Namespace: "series", Name: "read"},
				{Namespace: "series", Name: "write"},
				{Namespace: "writer", Name: "write"},
			}),
		},
		{
			name:      "curator inherits no capabilities from admin chain",
			roleNames: []string{"curator"},
			want: compileWant([]authority.Capability{
				{Namespace: "search", Name: "read"},
				{Namespace: "series", Name: "write"},
			}),
		},
		{
			name:      "grandchild role compiles only own capabilities",
			roleNames: []string{"auditor"},
			want:      compileWant([]authority.Capability{{Namespace: "audit", Name: "read"}}),
		},
		{
			name:      "root role compiles only own capabilities",
			roleNames: []string{"admin"},
			want: compileWant([]authority.Capability{
				{Namespace: "users", Name: "read"},
				{Namespace: "users", Name: "write"},
			}),
		},
		{
			name:      "exact capability pass-through without catalog",
			roleNames: []string{"unlisted"},
			want:      compileWant([]authority.Capability{{Namespace: "vault", Name: "open"}}),
		},
		{
			name:      "namespace wildcard expands catalog matches",
			roleNames: []string{"series-wild"},
			catalog:   catalog,
			want: compileWant([]authority.Capability{
				{Namespace: "series", Name: "publish"},
				{Namespace: "series", Name: "read"},
				{Namespace: "series", Name: "write"},
			}),
		},
		{
			name:      "full wildcard expands whole catalog",
			roleNames: []string{"all-wild"},
			catalog:   catalog,
			want: compileWant([]authority.Capability{
				{Namespace: "audit", Name: "read"},
				{Namespace: "series", Name: "publish"},
				{Namespace: "series", Name: "read"},
				{Namespace: "series", Name: "write"},
				{Namespace: "writer", Name: "write"},
			}),
		},
		{
			name:      "namespace wildcard with no catalog match expands to nothing",
			roleNames: []string{"payments-wild"},
			catalog:   catalog,
			want:      compileWant([]authority.Capability{}),
		},
		{
			name:      "dedup and sort order",
			roleNames: []string{"series-wild", "viewer", "multiple"},
			catalog:   catalog,
			want: compileWant([]authority.Capability{
				{Namespace: "alpha", Name: "beta"},
				{Namespace: "alpha", Name: "zeta"},
				{Namespace: "beta", Name: "alpha"},
				{Namespace: "series", Name: "publish"},
				{Namespace: "series", Name: "read"},
				{Namespace: "series", Name: "write"},
				{Namespace: "zeta", Name: "read"},
			}),
		},
		{
			name:      "proof is zeroed",
			roleNames: []string{"viewer"},
			want:      compileWant([]authority.Capability{{Namespace: "series", Name: "read"}}),
		},
		{
			name:      "role with no capabilities compiles to empty capabilities",
			roleNames: []string{"empty"},
			want:      compileWant([]authority.Capability{}),
		},
		{
			name:      "no roles compiles to empty capabilities",
			roleNames: nil,
			want:      compileWant([]authority.Capability{}),
		},
		{
			name:      "nil role set rejected",
			roleNames: []string{"viewer"},
			nilRoles:  true,
			wantErr:   ErrUnknownRole,
		},
		{
			name:      "nil role set rejected before empty scope",
			roleNames: []string{"viewer"},
			scope:     &emptyScope,
			nilRoles:  true,
			wantErr:   ErrUnknownRole,
		},
		{
			name:      "empty scope rejected",
			roleNames: []string{"viewer"},
			scope:     &emptyScope,
			wantErr:   ErrEmptyScope,
		},
		{
			name:      "empty scope rejected before unknown role",
			roleNames: []string{"ghost"},
			scope:     &emptyScope,
			wantErr:   ErrEmptyScope,
		},
		{
			name:      "unknown role rejected",
			roleNames: []string{"viewer", "ghost"},
			wantErr:   ErrUnknownRole,
		},
		{
			name:      "empty role name rejected",
			roleNames: []string{""},
			wantErr:   ErrUnknownRole,
		},
		{
			name:      "full wildcard without catalog rejected",
			roleNames: []string{"all-wild"},
			wantErr:   ErrCapabilityCatalogRequired,
		},
		{
			name:      "namespace wildcard without catalog rejected",
			roleNames: []string{"series-wild"},
			catalog:   CapabilityCatalog{},
			wantErr:   ErrCapabilityCatalogRequired,
		},
		{
			name:      "invalid capability string without colon rejected",
			roleNames: []string{"bare"},
			wantErr:   ErrInvalidCapability,
		},
		{
			name:      "invalid capability string with empty namespace rejected",
			roleNames: []string{"empty-ns"},
			wantErr:   ErrInvalidCapability,
		},
		{
			name:      "invalid capability string with empty name rejected",
			roleNames: []string{"empty-name"},
			wantErr:   ErrInvalidCapability,
		},
		{
			name:      "invalid capability string with empty wildcard namespace rejected",
			roleNames: []string{"empty-ns-wild"},
			wantErr:   ErrInvalidCapability,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			grant := compileTestGrant()
			if tc.scope != nil {
				grant.Scope = *tc.scope
			}
			roleSet := roles
			if tc.nilRoles {
				roleSet = nil
			}
			got, err := CompileAuthority(roleSet, tc.roleNames, tc.catalog, grant)
			if tc.wantErr != nil {
				if !errors.Is(err, tc.wantErr) {
					t.Fatalf("CompileAuthority(%s): got err=%v, want %v", tc.name, err, tc.wantErr)
				}
				return
			}
			if err != nil {
				t.Fatalf("CompileAuthority(%s): got err=%v, want nil", tc.name, err)
			}
			if !reflect.DeepEqual(got, tc.want) {
				t.Fatalf("CompileAuthority(%s): got %+v, want %+v", tc.name, got, tc.want)
			}
		})
	}
}

func TestCompileAuthorityScopeDimensions(t *testing.T) {
	t.Parallel()

	roles := compileTestRoles(t)
	window := authority.TimeWindow{
		Start: time.Date(2026, 6, 1, 0, 0, 0, 0, time.UTC),
		End:   time.Date(2026, 7, 1, 0, 0, 0, 0, time.UTC),
	}

	tests := []struct {
		name    string
		scope   authority.Scope
		wantErr error
	}{
		{name: "zero scope rejected", scope: authority.Scope{}, wantErr: ErrEmptyScope},
		{
			name: "explicit empty string dimensions rejected",
			scope: authority.Scope{
				Resources:     []string{},
				Subjects:      []string{},
				Actions:       []string{},
				Organizations: []string{},
				Geography:     []string{},
				Channels:      []string{},
			},
			wantErr: ErrEmptyScope,
		},
		{name: "resources dimension accepted", scope: authority.Scope{Resources: []string{"series:1"}}},
		{name: "subjects dimension accepted", scope: authority.Scope{Subjects: []string{"did:example:bob"}}},
		{name: "actions dimension accepted", scope: authority.Scope{Actions: []string{"read"}}},
		{name: "organizations dimension accepted", scope: authority.Scope{Organizations: []string{"org:1"}}},
		{name: "geography dimension accepted", scope: authority.Scope{Geography: []string{"US"}}},
		{name: "channels dimension accepted", scope: authority.Scope{Channels: []string{"api"}}},
		{name: "time window dimension accepted", scope: authority.Scope{TimeWindow: &window}},
		{name: "quantity dimension accepted", scope: authority.Scope{Quantity: &authority.Quantity{Unit: "operations", Limit: 10}}},
		{name: "monetary dimension accepted", scope: authority.Scope{Monetary: &authority.Monetary{Currency: "USD", Limit: 1000.5}}},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			grant := compileTestGrant()
			grant.Scope = tc.scope
			got, err := CompileAuthority(roles, []string{"viewer"}, nil, grant)
			if tc.wantErr != nil {
				if !errors.Is(err, tc.wantErr) {
					t.Fatalf("CompileAuthority(%s): got err=%v, want %v", tc.name, err, tc.wantErr)
				}
				return
			}
			if err != nil {
				t.Fatalf("CompileAuthority(%s): got err=%v, want nil", tc.name, err)
			}
			want := grant
			want.Capabilities = []authority.Capability{{Namespace: "series", Name: "read"}}
			want.Proof = authority.Proof{}
			if !reflect.DeepEqual(got, want) {
				t.Fatalf("CompileAuthority(%s): got %+v, want %+v", tc.name, got, want)
			}
		})
	}
}

func TestCompileAuthorityNoEscalation(t *testing.T) {
	t.Parallel()

	roles := compileTestRoles(t)
	catalog := compileTestCatalog()

	tests := []struct {
		name        string
		parentRoles []string
		childRoles  []string
		wantErr     error
	}{
		{name: "viewer grant remains within admin grant", parentRoles: []string{"all-wild"}, childRoles: []string{"viewer"}},
		{name: "union of explicit role grants remains within admin grant", parentRoles: []string{"all-wild"}, childRoles: []string{"viewer", "writer"}},
		{name: "admin grant escalates viewer grant", parentRoles: []string{"viewer"}, childRoles: []string{"all-wild"}, wantErr: delegation.ErrCapabilityEscalation},
		{name: "descendant writer grant escalates admin role grant", parentRoles: []string{"viewer"}, childRoles: []string{"writer"}, wantErr: delegation.ErrCapabilityEscalation},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			base := compileTestGrant()
			base.DelegationConstraints = authority.DelegationConstraints{}
			parent, err := CompileAuthority(roles, tc.parentRoles, catalog, base)
			if err != nil {
				t.Fatalf("CompileAuthority(parent): got err=%v, want nil", err)
			}
			child, err := CompileAuthority(roles, tc.childRoles, catalog, base)
			if err != nil {
				t.Fatalf("CompileAuthority(child): got err=%v, want nil", err)
			}
			if err := authority.Validate(&parent); err != nil {
				t.Fatalf("authority.Validate(parent): got err=%v, want nil", err)
			}
			if err := authority.Validate(&child); err != nil {
				t.Fatalf("authority.Validate(child): got err=%v, want nil", err)
			}
			if err := delegation.VerifySubset(&child, &parent); !errors.Is(err, tc.wantErr) {
				t.Fatalf("delegation.VerifySubset(child, parent): got err=%v, want %v", err, tc.wantErr)
			}
		})
	}
}
