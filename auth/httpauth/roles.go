package httpauth

import (
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strings"
)

var (
	// ErrEmptyRoleName is returned when a Role definition has a blank name.
	ErrEmptyRoleName = errors.New("httpauth: role name must not be empty")
	// ErrDuplicateRole is returned when two Role entries share the same name.
	ErrDuplicateRole = errors.New("httpauth: duplicate role name")
	// ErrUnknownRoleParent is returned when a Role references an undefined parent role.
	ErrUnknownRoleParent = errors.New("httpauth: unknown parent role")
	// ErrRoleCycle is returned when role inheritance contains a cycle.
	ErrRoleCycle = errors.New("httpauth: role inheritance cycle")
)

// Role defines one named role that inherits capabilities from Parents.
type Role struct {
	Name         string
	Parents      []string
	Capabilities []string
}

// RoleSet holds a cycle-free hierarchical role graph with precomputed capability inheritance.
type RoleSet struct {
	capsByRole map[string]map[string]bool
}

// NewRoleSet validates roles for duplicates, unknown parents, and cycles, then
// flattens inherited capabilities for each role.
func NewRoleSet(roles []Role) (*RoleSet, error) {
	byName := make(map[string]Role, len(roles))
	for _, role := range roles {
		name := strings.TrimSpace(role.Name)
		if name == "" {
			return nil, ErrEmptyRoleName
		}
		if _, exists := byName[name]; exists {
			return nil, fmt.Errorf("%w: %s", ErrDuplicateRole, name)
		}
		role.Name = name
		byName[name] = role
	}
	for _, role := range roles {
		for _, parent := range role.Parents {
			if _, ok := byName[parent]; !ok {
				return nil, fmt.Errorf("%w: %s -> %s", ErrUnknownRoleParent, role.Name, parent)
			}
		}
	}
	capsByRole := make(map[string]map[string]bool, len(byName))
	visiting := make(map[string]bool, len(byName))
	for name := range byName {
		if _, err := resolveRoleCaps(name, byName, capsByRole, visiting); err != nil {
			return nil, err
		}
	}
	return &RoleSet{capsByRole: capsByRole}, nil
}

func resolveRoleCaps(name string, byName map[string]Role, resolved map[string]map[string]bool, visiting map[string]bool) (map[string]bool, error) {
	if cached, ok := resolved[name]; ok {
		return cached, nil
	}
	if visiting[name] {
		return nil, fmt.Errorf("%w: %s", ErrRoleCycle, name)
	}
	visiting[name] = true
	role := byName[name]
	caps := make(map[string]bool, len(role.Capabilities))
	for _, c := range role.Capabilities {
		if trimmed := strings.TrimSpace(c); trimmed != "" {
			caps[trimmed] = true
		}
	}
	for _, parent := range role.Parents {
		parentCaps, err := resolveRoleCaps(parent, byName, resolved, visiting)
		if err != nil {
			return nil, err
		}
		for capName := range parentCaps {
			caps[capName] = true
		}
	}
	delete(visiting, name)
	resolved[name] = caps
	return caps, nil
}

// Capabilities returns the sorted deduplicated effective capabilities for roleNames.
func (rs *RoleSet) Capabilities(roleNames ...string) []string {
	if rs == nil || len(roleNames) == 0 {
		return nil
	}
	merged := make(map[string]bool)
	for _, roleName := range roleNames {
		for capName := range rs.capsByRole[roleName] {
			merged[capName] = true
		}
	}
	out := make([]string, 0, len(merged))
	for capName := range merged {
		out = append(out, capName)
	}
	slices.Sort(out)
	return out
}

// Has reports whether roleName is defined in the role set.
func (rs *RoleSet) Has(roleName string) bool {
	if rs == nil {
		return false
	}
	_, ok := rs.capsByRole[roleName]
	return ok
}

// Allows reports whether roleNames collectively grant every capability in required.
// Capability matching supports exact names ("series:read"), resource wildcards
// ("series:*"), and full wildcard ("*").
func (rs *RoleSet) Allows(roleNames []string, required ...string) bool {
	if len(required) == 0 {
		return true
	}
	if rs == nil || len(roleNames) == 0 {
		return false
	}
	for _, req := range required {
		if !rs.allowsOne(roleNames, req) {
			return false
		}
	}
	return true
}

func (rs *RoleSet) allowsOne(roleNames []string, required string) bool {
	ns, _, hasColon := strings.Cut(required, ":")
	for _, roleName := range roleNames {
		caps := rs.capsByRole[roleName]
		if caps == nil {
			continue
		}
		if caps["*"] || caps[required] {
			return true
		}
		if hasColon && caps[ns+":*"] {
			return true
		}
	}
	return false
}

// RequireCapabilities wraps an http.Handler and requires the actor's inherited roles
// in roleSet to satisfy every capability in required.
func RequireCapabilities[A any](rolesFn func(A) []string, roles *RoleSet, required []string, opts ...Option) func(http.Handler) http.Handler {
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
			if rolesFn == nil || roles == nil || !roles.Allows(rolesFn(actor), required...) {
				cfg.onError(w, r, http.StatusForbidden, ErrForbidden)
				return
			}
			next.ServeHTTP(w, r)
		})
	}
}
