// Package httpauth provides Bearer token authentication and method-level role
// authorization middleware over trust's JWT and cryptographic primitives.
package httpauth

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"time"
)

var (
	// ErrMissingBearer is returned when the Authorization header is absent.
	ErrMissingBearer = errors.New("httpauth: missing authorization header")
	// ErrInvalidBearer is returned when Authorization is not a single Bearer token.
	ErrInvalidBearer = errors.New("httpauth: invalid bearer authorization header")
	// ErrUnauthenticated is returned when token verification fails or identity is missing.
	ErrUnauthenticated = errors.New("httpauth: unauthenticated")
	// ErrForbidden is returned when an authenticated actor lacks a required role or is blocked.
	ErrForbidden = errors.New("httpauth: forbidden")
)

// Identity carries the verified token claims passed to an application actor resolver.
type Identity struct {
	Subject       string
	Email         string
	EmailVerified bool
	TokenVersion  int64
	Issuer        string
	Audience      []string
	ExpiresAt     time.Time
	Claims        map[string]any
}

// Verifier validates a raw Bearer token and returns its verified Identity.
type Verifier interface {
	Verify(ctx context.Context, rawToken string) (Identity, error)
}

// VerifierFunc adapts an ordinary function to the Verifier interface.
type VerifierFunc func(ctx context.Context, rawToken string) (Identity, error)

// Verify delegates to f.
func (f VerifierFunc) Verify(ctx context.Context, rawToken string) (Identity, error) {
	return f(ctx, rawToken)
}

// Resolver maps a verified token Identity to a caller-defined actor value.
type Resolver[A any] interface {
	Resolve(ctx context.Context, id Identity) (A, error)
}

// ResolverFunc adapts an ordinary function to the Resolver interface.
type ResolverFunc[A any] func(ctx context.Context, id Identity) (A, error)

// Resolve delegates to f.
func (f ResolverFunc[A]) Resolve(ctx context.Context, id Identity) (A, error) {
	return f(ctx, id)
}

// ErrorHandler writes an HTTP error response when authentication or authorization fails.
type ErrorHandler func(w http.ResponseWriter, r *http.Request, status int, err error)

type contextKey[T any] struct{}

// IdentityFromContext retrieves the verified Identity attached by Authenticate.
func IdentityFromContext(ctx context.Context) (Identity, bool) {
	id, ok := ctx.Value(contextKey[Identity]{}).(Identity)
	return id, ok
}

// ActorFromContext retrieves the resolved actor value attached by Authenticate.
func ActorFromContext[A any](ctx context.Context) (A, bool) {
	actor, ok := ctx.Value(contextKey[A]{}).(A)
	return actor, ok
}

// WithActor returns a child context carrying id and actor for testing or custom wrappers.
func WithActor[A any](ctx context.Context, id Identity, actor A) context.Context {
	ctx = context.WithValue(ctx, contextKey[Identity]{}, id)
	return context.WithValue(ctx, contextKey[A]{}, actor)
}

// ExtractBearer parses a single Authorization: Bearer <token> header strictly.
func ExtractBearer(r *http.Request) (string, error) {
	if r == nil {
		return "", ErrMissingBearer
	}
	values := r.Header.Values("Authorization")
	if len(values) == 0 {
		return "", ErrMissingBearer
	}
	if len(values) > 1 {
		return "", ErrInvalidBearer
	}
	scheme, rawToken, ok := strings.Cut(strings.TrimSpace(values[0]), " ")
	if !ok || !strings.EqualFold(scheme, "Bearer") {
		return "", ErrInvalidBearer
	}
	token := strings.TrimSpace(rawToken)
	if token == "" || strings.ContainsAny(token, " \t\r\n") {
		return "", ErrInvalidBearer
	}
	return token, nil
}

// Option customizes Authenticate middleware behavior.
type Option func(*authConfig)

type authConfig struct {
	onError ErrorHandler
}

// WithErrorHandler overrides the JSON error writer used on 401/403 responses.
func WithErrorHandler(fn ErrorHandler) Option {
	return func(c *authConfig) {
		if fn != nil {
			c.onError = fn
		}
	}
}

// Authenticate wraps an http.Handler with Bearer token verification and actor resolution.
func Authenticate[A any](verifier Verifier, resolver Resolver[A], opts ...Option) func(http.Handler) http.Handler {
	cfg := authConfig{onError: defaultErrorHandler}
	for _, opt := range opts {
		if opt != nil {
			opt(&cfg)
		}
	}
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if verifier == nil || resolver == nil {
				cfg.onError(w, r, http.StatusUnauthorized, ErrUnauthenticated)
				return
			}
			rawToken, err := ExtractBearer(r)
			if err != nil {
				cfg.onError(w, r, http.StatusUnauthorized, err)
				return
			}
			id, err := verifier.Verify(r.Context(), rawToken)
			if err != nil || strings.TrimSpace(id.Subject) == "" {
				if err == nil {
					err = ErrUnauthenticated
				}
				cfg.onError(w, r, http.StatusUnauthorized, fmt.Errorf("%w: %w", ErrUnauthenticated, err))
				return
			}
			actor, err := resolver.Resolve(r.Context(), id)
			if err != nil {
				status := http.StatusUnauthorized
				if errors.Is(err, ErrForbidden) {
					status = http.StatusForbidden
				}
				cfg.onError(w, r, status, err)
				return
			}
			ctx := WithActor(r.Context(), id, actor)
			next.ServeHTTP(w, r.WithContext(ctx))
		})
	}
}

// RequireRole wraps an http.Handler and allows only actors whose role is in allowed.
func RequireRole[A any](roleFn func(A) string, allowed []string, opts ...Option) func(http.Handler) http.Handler {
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
			if roleFn == nil || !slices.Contains(allowed, roleFn(actor)) {
				cfg.onError(w, r, http.StatusForbidden, ErrForbidden)
				return
			}
			next.ServeHTTP(w, r)
		})
	}
}

// MethodPolicy attaches optional authentication and role checks around an HTTP handler.
type MethodPolicy[A any] struct {
	Public   bool
	Roles    []string
	RoleFunc func(A) string
	Verifier Verifier
	Resolver Resolver[A]
	Options  []Option
}

// Wrap surrounds next with authentication and role enforcement configured in policy.
func Wrap[A any](policy MethodPolicy[A], next http.Handler) http.Handler {
	if policy.Public {
		return next
	}
	wrapped := next
	if len(policy.Roles) > 0 {
		wrapped = RequireRole(policy.RoleFunc, policy.Roles, policy.Options...)(wrapped)
	}
	return Authenticate(policy.Verifier, policy.Resolver, policy.Options...)(wrapped)
}

func defaultErrorHandler(w http.ResponseWriter, _ *http.Request, status int, err error) {
	if status == http.StatusUnauthorized {
		w.Header().Set("WWW-Authenticate", "Bearer")
	}
	code := "unauthorized"
	msg := "authentication required"
	if status == http.StatusForbidden {
		code = "forbidden"
		msg = "insufficient permissions"
	}
	if err != nil && errors.Is(err, ErrInvalidBearer) {
		code = "invalid_bearer"
	}
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(map[string]string{
		"code":  code,
		"error": msg,
	})
}
