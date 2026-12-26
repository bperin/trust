package httpauth

import (
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strings"
)

// Role tree validation sentinel errors returned by NewRoleSet.
var (
	ErrEmptyRoleName    = errors.New("httpauth: role name must not be empty")
	ErrDuplicateRole    = errors.New("httpauth: duplicate role name")
	ErrUnknownRoleAdmin = errors.New("httpauth: unknown role admin")
	ErrRoleCycle        = errors.New("httpauth: role admin chain contains a cycle")
	ErrNoRoot           = errors.New("httpauth: role tree has no root")
	ErrMultipleRoots    = errors.New("httpauth: role tree has multiple roots")
)

// Role describes one named role with its single admin parent and own capabilities.
type Role struct {
	Name         string   // unique role name
	Admin        string   // parent role that manages this role; "" = root
	Capabilities []string // this role's OWN explicit capabilities (no inheritance)
}

// RoleAuthority is the role tree that middleware and handlers read on every request.
type RoleAuthority interface {
	AllowsRoles(roleNames []string, required ...string) bool
	Capabilities(roleName string) []string
	CanManage(callerRole, targetRole string) bool
}

// RoleSet is a validated strict admin tree of roles with explicit own capabilities.
type RoleSet struct {
	roles map[string]Role
	root  string
}

var _ RoleAuthority = (*RoleSet)(nil)

// NewRoleSet validates roles and builds a strict admin tree with exactly one root.
func NewRoleSet(roles []Role) (*RoleSet, error) {
	byName, roots, err := indexRoles(roles)
	if err != nil {
		return nil, err
	}
	if err := validateAdmins(byName); err != nil {
		return nil, err
	}
	if len(roots) > 1 {
		return nil, fmt.Errorf("%w: %s", ErrMultipleRoots, strings.Join(roots, ", "))
	}
	if err := validateAcyclic(byName); err != nil {
		return nil, err
	}
	if len(roots) == 0 {
		return nil, ErrNoRoot
	}
	return &RoleSet{roles: byName, root: roots[0]}, nil
}

func indexRoles(roles []Role) (map[string]Role, []string, error) {
	byName := make(map[string]Role, len(roles))
	var roots []string
	for _, role := range roles {
		name := strings.TrimSpace(role.Name)
		if name == "" {
			return nil, nil, ErrEmptyRoleName
		}
		if _, exists := byName[name]; exists {
			return nil, nil, fmt.Errorf("%w: %s", ErrDuplicateRole, name)
		}
		admin := strings.TrimSpace(role.Admin)
		if admin == "" {
			roots = append(roots, name)
		}
		role.Name = name
		role.Admin = admin
		role.Capabilities = slices.Clone(role.Capabilities)
		byName[name] = role
	}
	return byName, roots, nil
}

func validateAdmins(byName map[string]Role) error {
	for _, role := range byName {
		if role.Admin == "" {
			continue
		}
		if _, ok := byName[role.Admin]; !ok {
			return fmt.Errorf("%w: %s -> %s", ErrUnknownRoleAdmin, role.Name, role.Admin)
		}
	}
	return nil
}

func validateAcyclic(byName map[string]Role) error {
	for name := range byName {
		seen := make(map[string]bool)
		for current := name; current != ""; current = byName[current].Admin {
			if seen[current] {
				return fmt.Errorf("%w: %s", ErrRoleCycle, current)
			}
			seen[current] = true
		}
	}
	return nil
}

// Capabilities returns the sorted, deduplicated capabilities owned by roleName.
func (rs *RoleSet) Capabilities(roleName string) []string {
	if rs == nil {
		return nil
	}
	if _, ok := rs.roles[roleName]; !ok {
		return nil
	}
	return rs.capabilitiesFor([]string{roleName})
}

func (rs *RoleSet) capabilitiesFor(roleNames []string) []string {
	if rs == nil {
		return nil
	}
	merged := make(map[string]bool)
	for _, roleName := range roleNames {
		if role, ok := rs.roles[roleName]; ok {
			for capability := range capabilitySet(role.Capabilities) {
				merged[capability] = true
			}
		}
	}
	out := make([]string, 0, len(merged))
	for capability := range merged {
		out = append(out, capability)
	}
	slices.Sort(out)
	return out
}

// Allows reports whether roleName's own capabilities satisfy every capability in required.
func (rs *RoleSet) Allows(roleName string, required ...string) bool {
	return rs.AllowsRoles([]string{roleName}, required...)
}

// AllowsRoles reports whether the union of roleNames' own capabilities satisfies required.
func (rs *RoleSet) AllowsRoles(roleNames []string, required ...string) bool {
	if len(required) == 0 {
		return true
	}
	if rs == nil {
		return false
	}
	caps := make(map[string]bool)
	for _, capability := range rs.capabilitiesFor(roleNames) {
		caps[capability] = true
	}
	return capsSatisfy(caps, required)
}

func capabilitySet(capabilities []string) map[string]bool {
	set := make(map[string]bool, len(capabilities))
	for _, capability := range capabilities {
		if trimmed := strings.TrimSpace(capability); trimmed != "" {
			set[trimmed] = true
		}
	}
	return set
}

func capsSatisfy(caps map[string]bool, required []string) bool {
	for _, req := range required {
		ns, _, hasColon := strings.Cut(req, ":")
		if caps["*"] || caps[req] {
			continue
		}
		if !hasColon || !caps[ns+":*"] {
			return false
		}
	}
	return true
}

// Has reports whether roleName is defined in the role set.
func (rs *RoleSet) Has(roleName string) bool {
	if rs == nil {
		return false
	}
	_, ok := rs.roles[roleName]
	return ok
}

// Admin returns the admin parent of roleName, or "" for the root and unknown roles.
func (rs *RoleSet) Admin(roleName string) string {
	if rs == nil {
		return ""
	}
	return rs.roles[roleName].Admin
}

// Root returns the root role name, or "" for a nil role set.
func (rs *RoleSet) Root() string {
	if rs == nil {
		return ""
	}
	return rs.root
}

// IsAncestor reports whether ancestor is role or lies on role's admin chain.
func (rs *RoleSet) IsAncestor(ancestor, role string) bool {
	if rs == nil || !rs.Has(ancestor) || !rs.Has(role) {
		return false
	}
	for current := role; current != ""; current = rs.roles[current].Admin {
		if current == ancestor {
			return true
		}
	}
	return false
}

// CanManage reports whether callerRole holds the OpenZeppelin-style admin-tree
// authority over targetRole: a role is managed by its admin role or any
// ancestor of that admin. The root role manages every role; a non-root holder
// never manages its own role. An unknown caller, empty target, or target that
// is the root (caller not root) returns false. The root caller is allowed for
// any non-empty target so callers can answer not-found instead of forbidden.
func (rs *RoleSet) CanManage(callerRole, targetRole string) bool {
	if rs == nil || callerRole == "" || targetRole == "" || !rs.Has(callerRole) {
		return false
	}
	if callerRole == rs.root {
		return true
	}
	if targetRole == rs.root {
		return false
	}
	admin := rs.Admin(targetRole)
	return admin != "" && rs.IsAncestor(callerRole, admin)
}

// RequireCapabilities wraps next and requires the actor's roles to satisfy required.
func RequireCapabilities[A any](rolesFn func(A) []string, roles RoleAuthority, required []string, opts ...Option) func(http.Handler) http.Handler {
	cfg := authConfig{onError: defaultErrorHandler}
	for _, opt := range opts {
		if opt != nil {
			opt(&cfg)
		}
	}
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			actor, ok := ActorFromContext[A](r.Context())
			if !ok {
				cfg.onError(w, r, http.StatusUnauthorized, ErrUnauthenticated)
				return
			}
			if rolesFn == nil || roles == nil || !roles.AllowsRoles(rolesFn(actor), required...) {
				cfg.onError(w, r, http.StatusForbidden, ErrForbidden)
				return
			}
			next.ServeHTTP(w, r)
		})
	}
}
