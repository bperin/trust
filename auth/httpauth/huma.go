package httpauth

import (
	"errors"
	"net/http"
	"slices"
	"strings"

	"github.com/danielgtaylor/huma/v2"
)

// NewHumaMiddleware returns a Huma v2 middleware that enforces Bearer token
// authentication and hierarchical RoleSet capabilities from ctx.Operation().Security.
func NewHumaMiddleware[A any](
	api huma.API,
	schemeName string,
	verifier Verifier,
	resolver Resolver[A],
	rolesFn func(A) []string,
	roles *RoleSet,
) func(huma.Context, func(huma.Context)) {
	return func(ctx huma.Context, next func(huma.Context)) {
		op := ctx.Operation()
		if op == nil || len(op.Security) == 0 {
			next(ctx)
			return
		}
		alternatives := schemeAlternatives(op.Security, schemeName)
		if len(alternatives) == 0 {
			next(ctx)
			return
		}
		if verifier == nil || resolver == nil || rolesFn == nil || roles == nil {
			writeHumaUnauthorized(api, ctx, ErrUnauthenticated)
			return
		}
		rawToken, err := extractBearerFromHuma(ctx)
		if err != nil {
			writeHumaUnauthorized(api, ctx, err)
			return
		}
		id, err := verifier.Verify(ctx.Context(), rawToken)
		if err != nil || strings.TrimSpace(id.Subject) == "" {
			writeHumaUnauthorized(api, ctx, ErrUnauthenticated)
			return
		}
		actor, err := resolver.Resolve(ctx.Context(), id)
		if err != nil {
			if errors.Is(err, ErrForbidden) {
				_ = huma.WriteErr(api, ctx, http.StatusForbidden, "insufficient permissions")
				return
			}
			writeHumaUnauthorized(api, ctx, ErrUnauthenticated)
			return
		}
		if !satisfiesAnyAlternative(roles, rolesFn(actor), alternatives) {
			_ = huma.WriteErr(api, ctx, http.StatusForbidden, "insufficient permissions")
			return
		}
		next(huma.WithContext(ctx, WithActor(ctx.Context(), id, actor)))
	}
}

// CollectCapabilities returns the sorted unique capability scopes declared under
// schemeName across all registered operations in spec.
func CollectCapabilities(spec *huma.OpenAPI, schemeName string) []string {
	if spec == nil || spec.Paths == nil {
		return nil
	}
	seen := make(map[string]bool)
	for _, item := range spec.Paths {
		if item == nil {
			continue
		}
		for _, op := range pathOperations(item) {
			if op == nil {
				continue
			}
			for _, reqs := range schemeAlternatives(op.Security, schemeName) {
				for _, scope := range reqs {
					if trimmed := strings.TrimSpace(scope); trimmed != "" {
						seen[trimmed] = true
					}
				}
			}
		}
	}
	out := make([]string, 0, len(seen))
	for scope := range seen {
		out = append(out, scope)
	}
	slices.Sort(out)
	return out
}

func schemeAlternatives(security []map[string][]string, schemeName string) [][]string {
	var alts [][]string
	for _, req := range security {
		if scopes, ok := req[schemeName]; ok {
			alts = append(alts, scopes)
		}
	}
	return alts
}

func satisfiesAnyAlternative(roles *RoleSet, actorRoles []string, alternatives [][]string) bool {
	for _, required := range alternatives {
		if roles.AllowsRoles(actorRoles, required...) {
			return true
		}
	}
	return false
}

func extractBearerFromHuma(ctx huma.Context) (string, error) {
	var values []string
	ctx.EachHeader(func(name, value string) {
		if strings.EqualFold(name, "Authorization") {
			values = append(values, value)
		}
	})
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

func writeHumaUnauthorized(api huma.API, ctx huma.Context, err error) {
	ctx.SetHeader("WWW-Authenticate", "Bearer")
	msg := "authentication required"
	if errors.Is(err, ErrInvalidBearer) {
		msg = "invalid bearer authorization header"
	}
	_ = huma.WriteErr(api, ctx, http.StatusUnauthorized, msg)
}

func pathOperations(item *huma.PathItem) []*huma.Operation {
	return []*huma.Operation{
		item.Get, item.Put, item.Post, item.Delete,
		item.Options, item.Head, item.Patch, item.Trace,
	}
}
