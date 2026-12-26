package users

import "time"

// Package defaults for Bearer auth, bootstrap, and Huma security wiring, plus
// the org-root authority policy. The root is the single delegating authority a
// session chain hangs from; user authorities are its direct, non-delegable
// children.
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
	// authorityRootKeyID is the Proof.KeyID of the org-root signing key.
	authorityRootKeyID = "org-root"
	// authorityRootSubject is the Subject of the org-root authority.
	authorityRootSubject = "org:root"
	// authorityRootMaxDepth bounds delegation hops below the org root.
	authorityRootMaxDepth = 3
	// authorityRootLifetime is how long a freshly built org root stays valid.
	authorityRootLifetime = 10 * 365 * 24 * time.Hour
	// authorityRootBackdate keeps the root valid across small clock skew at issuance.
	authorityRootBackdate = time.Minute
	// authorityRootHKDFInfo domain-separates the root key from the JWT signing key.
	authorityRootHKDFInfo = "trust-users-authority-root"
)
