package users

import (
	"crypto/rand"
	"encoding/json/v2"
	"errors"
	"fmt"
	"slices"
	"strings"
)

// Status is an account lifecycle state; only active accounts may authenticate.
type Status string

// Account statuses.
const (
	StatusActive   Status = "active"
	StatusDisabled Status = "disabled"
)

// EventKind names an audited account mutation.
type EventKind string

// Audit event kinds written by Store mutations.
const (
	EventCreated            EventKind = "user.created"
	EventPasswordChanged    EventKind = "user.password_changed"
	EventRoleChanged        EventKind = "user.role_changed"
	EventStatusChanged      EventKind = "user.status_changed"
	EventDisplayNameChanged EventKind = "user.display_name_changed"
	EventDeleted            EventKind = "user.deleted"
	// EventBootstrapSignedAway records the deployer account being locked once
	// another active root admin exists (the OpenZeppelin sign-away).
	EventBootstrapSignedAway EventKind = "user.bootstrap_signed_away"
	// EventBootstrapFinalized records an armed bootstrap account converted in
	// place into the requested final (bootstrap=false) root admin by trustauth init.
	EventBootstrapFinalized EventKind = "user.bootstrap_finalized"
	// EventRenounced records a caller locking its own account via renounce.
	EventRenounced EventKind = "user.role_renounced"
	// EventLoginSucceeded records a password login that minted a Bearer token; detail is {"email": ...}.
	EventLoginSucceeded EventKind = "auth.login"
	// EventLoginFailed records a rejected login with {"reason": ...} and no credential material.
	EventLoginFailed EventKind = "auth.login_failed"
)

// Domain sentinel errors returned by Store.
var (
	ErrUserNotFound     = errors.New("users: user not found")
	ErrRoleNotFound     = errors.New("users: role not found")
	ErrEmailTaken       = errors.New("users: email is already registered")
	ErrLastAdmin        = errors.New("users: cannot remove the last active admin")
	ErrRoleCycle        = errors.New("users: role admin chain contains a cycle")
	ErrUnknownRoleAdmin = errors.New("users: role admin does not exist")
	ErrMultipleRoots    = errors.New("users: role tree has more than one root")
	ErrEmptyRoleName    = errors.New("users: role name must not be empty")
	ErrRoleInUse        = errors.New("users: role is still used by users or child roles")
	ErrInvalidEmail     = errors.New("users: email must not be empty")
	ErrInvalidStatus    = errors.New("users: status must not be empty")
	ErrInvalidEvent     = errors.New("users: audit event needs a user id, a kind, and a JSON detail")
	// ErrInvalidCredentials hides which login factor failed so callers cannot
	// probe for registered emails or disabled accounts.
	ErrInvalidCredentials = errors.New("users: invalid email or password")
	// ErrTooManyAttempts reports a temporarily locked email after repeated login failures.
	ErrTooManyAttempts = errors.New("users: too many login attempts")
	// ErrInvalidBootstrapAdmin reports a malformed bootstrap admin spec.
	ErrInvalidBootstrapAdmin = errors.New("users: bootstrap admin must be email:password")
	// ErrBootstrapReactivation rejects re-activating the immutable bootstrap admin.
	ErrBootstrapReactivation = errors.New("users: bootstrap admin cannot be re-activated")
	// ErrBootstrapStillArmed refuses startup while the bootstrap admin is the
	// only active root admin.
	ErrBootstrapStillArmed = errors.New("users: bootstrap admin is still armed")
)

func normalizeEmail(email string) string {
	return strings.ToLower(strings.TrimSpace(email))
}

func resolveUserID(id string) (string, error) {
	id = strings.TrimSpace(id)
	if id != "" {
		return id, nil
	}
	return newUUID()
}

// newUUID returns a random RFC 9562 version 4 UUID string.
func newUUID() (string, error) {
	var raw [16]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return "", fmt.Errorf("users: generate user id: %w", err)
	}
	raw[6] = (raw[6] & 0x0f) | 0x40
	raw[8] = (raw[8] & 0x3f) | 0x80
	return fmt.Sprintf("%x-%x-%x-%x-%x", raw[0:4], raw[4:6], raw[6:8], raw[8:10], raw[10:16]), nil
}

func encodeDetail(detail map[string]any) ([]byte, error) {
	raw, err := json.Marshal(detail, json.Deterministic(true))
	if err != nil {
		return nil, fmt.Errorf("users: encode event detail: %w", err)
	}
	return raw, nil
}

func validEventDetail(detail []byte) bool {
	var probe any
	return json.Unmarshal(detail, &probe) == nil
}

func normalizeCapabilities(capabilities []string) []string {
	normalized := make([]string, 0, len(capabilities))
	seen := make(map[string]bool, len(capabilities))
	for _, raw := range capabilities {
		capability := strings.TrimSpace(raw)
		if capability == "" || seen[capability] {
			continue
		}
		seen[capability] = true
		normalized = append(normalized, capability)
	}
	slices.Sort(normalized)
	return normalized
}

func hasRole(roles []Role, name string) bool {
	for _, role := range roles {
		if role.Name == name {
			return true
		}
	}
	return false
}

func rootRoleNames(roles []Role) []string {
	roots := make([]string, 0, 1)
	for _, role := range roles {
		if role.Admin == "" {
			roots = append(roots, role.Name)
		}
	}
	return roots
}

// soleRootRole returns the single root role name, or "" when there are none or several.
func soleRootRole(roles []Role) string {
	roots := rootRoleNames(roles)
	if len(roots) != 1 {
		return ""
	}
	return roots[0]
}

func replaceRole(existing []Role, role Role) []Role {
	candidate := make([]Role, 0, len(existing)+1)
	replaced := false
	for _, current := range existing {
		if current.Name == role.Name {
			candidate = append(candidate, role)
			replaced = true
			continue
		}
		candidate = append(candidate, current)
	}
	if !replaced {
		candidate = append(candidate, role)
	}
	return candidate
}

// validateRoleTree requires each non-root admin to exist and rejects cycles and extra roots.
func validateRoleTree(roles []Role) error {
	byName := make(map[string]Role, len(roles))
	roots := 0
	for _, role := range roles {
		byName[role.Name] = role
		if role.Admin == "" {
			roots++
		}
	}
	for _, role := range roles {
		if err := checkAdminChain(role.Name, byName); err != nil {
			return err
		}
	}
	if roots > 1 {
		return ErrMultipleRoots
	}
	return nil
}

func checkAdminChain(name string, byName map[string]Role) error {
	seen := make(map[string]bool)
	for current := name; current != ""; {
		if seen[current] {
			return fmt.Errorf("%w: %s", ErrRoleCycle, current)
		}
		seen[current] = true
		role, ok := byName[current]
		if !ok {
			return fmt.Errorf("%w: %s", ErrUnknownRoleAdmin, current)
		}
		current = role.Admin
	}
	return nil
}
