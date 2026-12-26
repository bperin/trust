package users

import (
	"context"
	"errors"
	"log/slog"
	"net/http"
	"time"

	"github.com/bperin/trust/auth/httpauth"
	huma "github.com/danielgtaylor/huma/v2"
)

// LoginRequest is the POST /api/auth/login request body.
type LoginRequest struct {
	Email    string `json:"email" doc:"Account email address"`
	Password string `json:"password" doc:"Account password"`
}

type loginInput struct {
	Body LoginRequest
}

// UserView is the public account shape returned by the auth endpoints; it
// omits the password hash and auth version.
type UserView struct {
	ID          string `json:"id"`
	Email       string `json:"email"`
	DisplayName string `json:"displayName"`
	Role        string `json:"role"`
	Status      string `json:"status"`
}

// LoginResponse is the POST /api/auth/login payload.
type LoginResponse struct {
	Token     string    `json:"token"`
	ExpiresAt time.Time `json:"expiresAt"`
	User      UserView  `json:"user"`
}

type loginOutput struct {
	Body LoginResponse
}

type meInput struct{}

// MeResponse is the GET /api/auth/me payload.
type MeResponse struct {
	User UserView `json:"user"`
}

type meOutput struct {
	Body MeResponse
}

type permissionsInput struct{}

// PermissionsResponse is the GET /api/auth/permissions payload. Capabilities
// are the caller role's granted capabilities; Available is the live set of
// capability scopes declared by Huma operations.
type PermissionsResponse struct {
	Role         string   `json:"role"`
	Capabilities []string `json:"capabilities"`
	Available    []string `json:"available"`
}

type permissionsOutput struct {
	Body PermissionsResponse
}

type renounceInput struct{}

type renounceOutput struct{}

type authHandlers struct {
	auth *Auth
	api  huma.API
}

// Mount installs the Bearer capability middleware and the /api/auth,
// /api/roles, and /api/users operations on api. It must run before any
// operation is registered because Huma captures the middleware chain at
// registration time. Scope checks use the RoleSet snapshot built by NewAuth,
// so role mutations take effect after the process restarts.
func (a *Auth) Mount(api huma.API) {
	api.UseMiddleware(httpauth.NewHumaMiddleware[User](
		api, SchemeName, a.signer, a, rolesFn, a.roles,
	))
	h := &authHandlers{auth: a, api: api}
	h.register(api)
	(&rbacHandlers{auth: a}).register(api)
}

func (h *authHandlers) register(api huma.API) {
	huma.Register(api, huma.Operation{
		OperationID: "login", Method: http.MethodPost, Path: "/api/auth/login",
		Summary: "Exchange email and password for a Bearer token", Tags: []string{"auth"},
	}, h.login)
	huma.Register(api, huma.Operation{
		OperationID: "getCurrentUser", Method: http.MethodGet, Path: "/api/auth/me",
		Summary: "Get the authenticated user", Tags: []string{"auth"},
		Security: bearerSecurity(),
	}, h.me)
	huma.Register(api, huma.Operation{
		OperationID: "getPermissions", Method: http.MethodGet, Path: "/api/auth/permissions",
		Summary: "Get the caller's role capabilities and API capability scopes", Tags: []string{"auth"},
		Security: bearerSecurity(),
	}, h.permissions)
	huma.Register(api, huma.Operation{
		OperationID: "renounceRole", Method: http.MethodPost, Path: "/api/auth/renounce",
		Summary: "Renounce the caller's own account", Tags: []string{"auth"},
		Security:      bearerSecurity(),
		DefaultStatus: http.StatusNoContent,
	}, h.renounce)
}

// bearerSecurity requires a valid Bearer token without requiring a capability.
func bearerSecurity() []map[string][]string {
	return []map[string][]string{{SchemeName: {}}}
}

func (h *authHandlers) login(ctx context.Context, in *loginInput) (*loginOutput, error) {
	result, err := h.auth.Login(ctx, in.Body.Email, in.Body.Password)
	if errors.Is(err, ErrInvalidCredentials) {
		return nil, huma.Error401Unauthorized("invalid email or password")
	}
	if err != nil {
		slog.Error("auth: login failed", "error", err)
		return nil, huma.Error500InternalServerError("could not sign in")
	}
	return &loginOutput{Body: LoginResponse{
		Token:     result.Token,
		ExpiresAt: result.ExpiresAt,
		User:      userViewOf(result.User),
	}}, nil
}

func (h *authHandlers) me(ctx context.Context, _ *meInput) (*meOutput, error) {
	user, ok := httpauth.ActorFromContext[User](ctx)
	if !ok {
		return nil, huma.Error401Unauthorized("authentication required")
	}
	return &meOutput{Body: MeResponse{User: userViewOf(user)}}, nil
}

func (h *authHandlers) permissions(ctx context.Context, _ *permissionsInput) (*permissionsOutput, error) {
	user, ok := httpauth.ActorFromContext[User](ctx)
	if !ok {
		return nil, huma.Error401Unauthorized("authentication required")
	}
	return &permissionsOutput{Body: PermissionsResponse{
		Role:         user.Role,
		Capabilities: nonNilCapabilities(h.auth.Capabilities(user.Role)),
		Available:    nonNilCapabilities(httpauth.CollectCapabilities(h.api.OpenAPI(), SchemeName)),
	}}, nil
}

// renounce locks the caller's own account (OpenZeppelin renounceRole). There is
// no target parameter: only the authenticated account can be renounced. The
// last active root admin is refused with 409 by the shared admin guard.
func (h *authHandlers) renounce(ctx context.Context, _ *renounceInput) (*renounceOutput, error) {
	user, ok := httpauth.ActorFromContext[User](ctx)
	if !ok {
		return nil, huma.Error401Unauthorized("authentication required")
	}
	if err := h.auth.store.RenounceRole(ctx, user.ID); err != nil {
		return nil, rbacError(err)
	}
	return &renounceOutput{}, nil
}

func userViewOf(user User) UserView {
	return UserView{
		ID:          user.ID,
		Email:       user.Email,
		DisplayName: user.DisplayName,
		Role:        user.Role,
		Status:      user.Status,
	}
}

func nonNilCapabilities(values []string) []string {
	if values == nil {
		return []string{}
	}
	return values
}
