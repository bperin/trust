// Command trustauth initializes the trust users/roles/session schema.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"runtime/debug"
	"strings"
	"syscall"
	"time"

	"github.com/bperin/trust/auth/users"
	"github.com/jackc/pgx/v5/pgxpool"
)

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	os.Exit(run(ctx, os.Args[1:], os.Stdout, os.Stderr))
}

func run(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		usage(stderr)
		return 2
	}
	switch args[0] {
	case "init":
		return runInit(ctx, args[1:], stdout, stderr)
	case "version":
		fmt.Fprintf(stdout, "trustauth %s\n", versionString())
		return 0
	case "help", "-h", "--help":
		usage(stdout)
		return 0
	default:
		fmt.Fprintf(stderr, "trustauth: unknown command %q\n\n", args[0])
		usage(stderr)
		return 2
	}
}

func usage(w io.Writer) {
	fmt.Fprintln(w, "usage: trustauth <command> [flags]")
	fmt.Fprintln(w)
	fmt.Fprintln(w, "commands:")
	fmt.Fprintln(w, "  init       apply the embedded auth schema and optionally provision a final root admin")
	fmt.Fprintln(w, "  version    print the trustauth version")
	fmt.Fprintln(w, "  help       show this help")
	fmt.Fprintln(w)
	fmt.Fprintln(w, "run \"trustauth init --help\" for init flags")
}

func runInit(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("trustauth init", flag.ContinueOnError)
	fs.SetOutput(stderr)
	fs.Usage = func() {
		fmt.Fprintln(stderr, "usage: trustauth init --dsn postgres://... [--bootstrap-admin email:password]")
		fs.PrintDefaults()
	}
	dsn := fs.String("dsn", "", "PostgreSQL connection string (required)")
	bootstrap := fs.String("bootstrap-admin", "", "final root admin spec as email:password (optional; not the RETARD_BOOTSTRAP_ADMIN deployer)")
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	if fs.NArg() > 0 {
		fmt.Fprintf(stderr, "trustauth: init takes no positional arguments, got %q\n", fs.Args())
		fs.Usage()
		return 2
	}
	if strings.TrimSpace(*dsn) == "" {
		fmt.Fprintln(stderr, "trustauth: init requires --dsn")
		fs.Usage()
		return 2
	}
	if err := initDatabase(ctx, *dsn, *bootstrap, stdout); err != nil {
		fmt.Fprintf(stderr, "trustauth: init: %v\n", err)
		return 1
	}
	return 0
}

func initDatabase(ctx context.Context, dsn, bootstrap string, out io.Writer) error {
	ctx, cancel := context.WithTimeout(ctx, time.Minute)
	defer cancel()
	pool, err := pgxpool.New(ctx, dsn)
	if err != nil {
		return fmt.Errorf("open postgres pool: %w", err)
	}
	defer pool.Close()
	if err := pool.Ping(ctx); err != nil {
		return fmt.Errorf("connect to postgres: %w", err)
	}
	report, err := users.MigrateWithReport(ctx, pool)
	if err != nil {
		return err
	}
	for _, version := range report.Applied {
		fmt.Fprintf(out, "applied %s\n", version)
	}
	for _, version := range report.Skipped {
		fmt.Fprintf(out, "skipped %s\n", version)
	}
	spec := strings.TrimSpace(bootstrap)
	if spec == "" {
		return nil
	}
	user, changed, err := users.BootstrapAdmin(ctx, users.NewStore(pool), spec)
	if err != nil {
		return fmt.Errorf("root admin: %w", err)
	}
	if changed {
		fmt.Fprintf(out, "root admin: created or promoted %s (role %s)\n", user.Email, user.Role)
		return nil
	}
	fmt.Fprintf(out, "root admin: unchanged; root admin already exists (%s, role %s)\n", user.Email, user.Role)
	return nil
}

func versionString() string {
	if info, ok := debug.ReadBuildInfo(); ok && info.Main.Version != "" && info.Main.Version != "(devel)" {
		return info.Main.Version
	}
	return "dev"
}
