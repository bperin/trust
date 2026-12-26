package users

import (
	"errors"
	"testing"
)

// TestFixedBootstrapAdminCannotRepairLegacyArmedBootstrap is a FINDING test
// (Medium): a database left with an armed bootstrap root (the exact state
// produced by pre-10f517e `trustauth init --bootstrap-admin`) cannot be
// repaired by the fixed command. BootstrapAdmin treats any existing root,
// including an armed bootstrap one, as idempotent no-op; the next
// BootBootstrapAdmin still refuses startup with ErrBootstrapStillArmed.
func TestFixedBootstrapAdminCannotRepairLegacyArmedBootstrap(t *testing.T) {
	env := openTestEnv(t)
	ctx := t.Context()

	// Simulate the pre-fix CLI: BootstrapAdmin armed a sole bootstrap root.
	legacy, created, err := bootstrapDeployer(ctx, env.store, "legacy@example.test:legacy-secret")
	if err != nil || !created || !legacy.Bootstrap {
		t.Fatalf("seed legacy armed bootstrap root: created=%v bootstrap=%v err=%v", created, legacy.Bootstrap, err)
	}

	// Fixed `trustauth init --bootstrap-admin` with a final-root spec.
	final, changed, err := BootstrapAdmin(ctx, env.store, "final@example.test:final-secret")
	if err != nil {
		t.Fatalf("BootstrapAdmin repair attempt: %v", err)
	}
	if changed {
		t.Logf("BootstrapAdmin repaired/changed the armed state (returned %s)", final.Email)
	}
	if !changed {
		t.Logf("BootstrapAdmin no-op: returned %s (bootstrap=%v), changed=false", final.Email, final.Bootstrap)
	}

	// Next serve boot.
	out, bootErr := BootBootstrapAdmin(ctx, env.store, "legacy@example.test:legacy-secret")
	if bootErr != nil {
		if !errors.Is(bootErr, ErrBootstrapStillArmed) {
			t.Errorf("unexpected boot error = %v, want ErrBootstrapStillArmed", bootErr)
		}
		t.Errorf("FINDING (Medium): after fixed BootstrapAdmin on an armed-bootstrap DB, BootBootstrapAdmin still fails: %v (out=%+v, final changed=%v)", bootErr, out, changed)
	}
}
