package httpauth

import (
	"cmp"
	"errors"
	"fmt"
	"slices"
	"strings"

	"github.com/bperin/trust/authority"
)

// CapabilityCatalog is the set of grantable capabilities that wildcard grants expand against.
type CapabilityCatalog map[authority.Capability]struct{}

// Sentinel errors returned by CompileAuthority.
var (
	ErrCapabilityCatalogRequired = errors.New("httpauth: capability catalog required for wildcard")
	ErrEmptyScope                = errors.New("httpauth: binding scope must not be empty")
	ErrUnknownRole               = errors.New("httpauth: unknown role")
	ErrInvalidCapability         = errors.New("httpauth: invalid capability string")
)

// CompileAuthority unions the explicit capabilities of roleNames into an unsigned authority grant with expanded capabilities.
func CompileAuthority(roles *RoleSet, roleNames []string, catalog CapabilityCatalog, grant authority.Authority) (authority.Authority, error) {
	if roles == nil {
		return authority.Authority{}, ErrUnknownRole
	}
	if scopeEmpty(grant.Scope) {
		return authority.Authority{}, ErrEmptyScope
	}
	for _, roleName := range roleNames {
		if !roles.Has(roleName) {
			return authority.Authority{}, fmt.Errorf("%w: %s", ErrUnknownRole, roleName)
		}
	}
	expanded := make(map[authority.Capability]struct{})
	for _, capability := range roles.capabilitiesFor(roleNames) {
		if err := expandCapability(capability, catalog, expanded); err != nil {
			return authority.Authority{}, err
		}
	}
	grant.Capabilities = sortedCapabilities(expanded)
	grant.Proof = authority.Proof{}
	return grant, nil
}

func scopeEmpty(scope authority.Scope) bool {
	if scope.TimeWindow != nil || scope.Quantity != nil || scope.Monetary != nil {
		return false
	}
	return len(scope.Resources) == 0 &&
		len(scope.Subjects) == 0 &&
		len(scope.Actions) == 0 &&
		len(scope.Organizations) == 0 &&
		len(scope.Geography) == 0 &&
		len(scope.Channels) == 0
}

func expandCapability(raw string, catalog CapabilityCatalog, out map[authority.Capability]struct{}) error {
	if raw == "*" {
		return addCatalog(catalog, "", out)
	}
	namespace, name, ok := strings.Cut(raw, ":")
	if !ok || namespace == "" || name == "" {
		return fmt.Errorf("%w: %q", ErrInvalidCapability, raw)
	}
	if name == "*" {
		return addCatalog(catalog, namespace, out)
	}
	out[authority.Capability{Namespace: namespace, Name: name}] = struct{}{}
	return nil
}

func addCatalog(catalog CapabilityCatalog, namespace string, out map[authority.Capability]struct{}) error {
	if len(catalog) == 0 {
		return ErrCapabilityCatalogRequired
	}
	for capability := range catalog {
		if namespace == "" || capability.Namespace == namespace {
			out[capability] = struct{}{}
		}
	}
	return nil
}

func sortedCapabilities(set map[authority.Capability]struct{}) []authority.Capability {
	out := make([]authority.Capability, 0, len(set))
	for capability := range set {
		out = append(out, capability)
	}
	slices.SortFunc(out, func(a, b authority.Capability) int {
		if c := cmp.Compare(a.Namespace, b.Namespace); c != 0 {
			return c
		}
		return cmp.Compare(a.Name, b.Name)
	})
	return out
}
