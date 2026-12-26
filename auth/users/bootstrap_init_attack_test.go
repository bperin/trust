package users

import (
	"errors"
	"testing"
)

// TestTrustauthInitBootstrapAdminBlocksServeBoot is a FINDING test (Medium).
// trustauth init --bootstrap-admin runs Migrate then BootstrapAdmin, which
// creates the deployer account with bootstrap=true and leaves it armed. A
// consumer that then boots through BootBootstrapAdmin (retard serve does) sees
// an existing armed bootstrap admin that this boot did not create and refuses
// to start with ErrBootstrapStillArmed. A second init cannot add another root
// (BootstrapAdmin is idempotent once any root exists), and the API is not
// reachable because serve never listens, so the CLI bootstrap path locks the
// operator out of the server it prepared.
func TestTrustauthInitBootstrapAdminBlocksServeBoot(t *testing.T) {
	env := openTestEnv(t)
	ctx := t.Context()
	const initSpec = "operator@example.test:operator-secret"

	// Exactly what trustauth init --bootstrap-admin does after Migrate.
	seeded, created, err := BootstrapAdmin(ctx, env.store, initSpec)
	if err != nil {
		t.Fatalf("BootstrapAdmin (trustauth init --bootstrap-admin): %v", err)
	}
	if !created {
		t.Fatal("first BootstrapAdmin created = false, want true")
	}

	// Exactly what retard serve does on the same database.
	out, bootErr := BootBootstrapAdmin(ctx, env.store, initSpec)
	if bootErr != nil {
		t.Errorf("FINDING (Medium): after trustauth init --bootstrap-admin, next BootBootstrapAdmin returned %v (out=%+v), want nil startup", bootErr, out)
		if !errors.Is(bootErr, ErrBootstrapStillArmed) {
			t.Errorf("BootBootstrapAdmin error = %v, want ErrBootstrapStillArmed", bootErr)
		}
	}

	// No CLI escape hatch: a second init, with the same or a different spec,
	// neither adds a second root nor touches the first account.
	for _, spec := range []string{initSpec, "second@example.test:second-secret"} {
		second, changed, err := BootstrapAdmin(ctx, env.store, spec)
		if err != nil {
			t.Fatalf("second BootstrapAdmin(%q): %v", spec, err)
		}
		if changed {
			t.Errorf("second BootstrapAdmin(%q) changed = true, want false (root already exists)", spec)
		}
		if second.ID != seeded.ID || second.Email != seeded.Email {
			t.Errorf("second BootstrapAdmin(%q) returned %s, want unchanged %s", spec, second.Email, seeded.Email)
		}
	}

	users, err := env.store.ListUsers(ctx)
	if err != nil {
		t.Fatalf("ListUsers: %v", err)
	}
	roots := 0
	for _, user := range users {
		if user.Role == "admin" && user.Status == string(StatusActive) {
			roots++
		}
	}
	if roots != 1 {
		t.Errorf("active root admins after two trustauth inits = %d, want 1 (only the armed bootstrap)", roots)
	}
}
