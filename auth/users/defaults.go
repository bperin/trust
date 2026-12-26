package users

import "time"

// Package defaults for Bearer auth, bootstrap, and Huma security wiring.
const (
	// DefaultTokenTTL is the Bearer token lifetime when AuthConfig.TTL is zero.
	DefaultTokenTTL = 12 * time.Hour
	// DefaultIssuer is the JWT issuer when AuthConfig.Issuer is empty.
	DefaultIssuer = "trust"
	// DefaultAudience is the JWT audience when AuthConfig.Audience is empty.
	DefaultAudience = "trust-api"
	// SchemeName is the Huma security scheme and Bearer scheme name.
	SchemeName = "bearer"
	// BootstrapActor is the audit actor recorded for bootstrap admin changes.
	BootstrapActor = "bootstrap"
)
