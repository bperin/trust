package users

import (
	"context"
	"errors"
	"log/slog"
	"net/http"
	"strings"
	"time"

	"github.com/bperin/trust/auth/httpauth"
	"github.com/bperin/trust/auth/password"
	huma "github.com/danielgtaylor/huma/v2"
)

// CapabilityScope names one users/roles admin API permission declared in Huma
// Security requirements. T03's Bearer middleware enforces them; only reads
// carry a scope, while user and role mutations are authorized by the role-admin
// tree through Auth.CanManage.
type CapabilityScope string

// Users and roles admin API capability scopes.
const ScopeUsersRead CapabilityScope = "users:read"

// The users and roles admin API returns wrapped payloads: GET /api/roles
// answers {"roles": [...]}, PUT /api/roles/{name} answers {"role": {...}},
// GET /api/users answers {"users": [...]}, and POST/GET/PATCH on /api/users
// answer {"user": {...}}. DELETE returns 204 No Content. Successful role writes
// reload the live role tree before returning; a reload failure leaves the write
// committed, so the API logs it and answers 500.

// RoleView is the public role shape returned by the roles admin endpoints.
type RoleView struct {
	Name         string   `json:"name"`
	Admin        string   `json:"admin"`
	Capabilities []string `json:"capabilities"`
}

// RolesResponse is the GET /api/roles payload.
type RolesResponse struct {
	Roles []RoleView `json:"roles"`
}

// RoleResponse is the PUT /api/roles/{name} payload.
type RoleResponse struct {
	Role RoleView `json:"role"`
}

// UpsertRoleRequest is the PUT /api/roles/{name} request body.
type UpsertRoleRequest struct {
	Admin        string   `json:"admin" doc:"Parent role name; an empty string marks the root role"`
	Capabilities []string `json:"capabilities,omitempty" doc:"Explicit capabilities granted to the role"`
}

// AdminUserView is the user shape returned by the users admin endpoints. It
// exposes the account lifecycle fields and never includes password material.
type AdminUserView struct {
	ID          string    `json:"id"`
	Email       string    `json:"email"`
	DisplayName string    `json:"displayName"`
	Role        string    `json:"role"`
	Status      string    `json:"status"`
	AuthVersion int32     `json:"authVersion"`
	Bootstrap   bool      `json:"bootstrap"`
	CreatedAt   time.Time `json:"createdAt"`
	UpdatedAt   time.Time `json:"updatedAt"`
}

// UsersResponse is the GET /api/users payload.
type UsersResponse struct {
	Users []AdminUserView `json:"users"`
}

// UserResponse is the POST/GET/PATCH /api/users payload.
type UserResponse struct {
	User AdminUserView `json:"user"`
}

// CreateUserRequest is the POST /api/users request body.
type CreateUserRequest struct {
	Email       string `json:"email" doc:"Unique account email, normalized to lower case"`
	Password    string `json:"password" doc:"Initial password, stored as a trust password hash"`
	DisplayName string `json:"displayName,omitempty" doc:"Display name"`
	Role        string `json:"role" doc:"Existing role name"`
}

// UpdateUserRequest is the PATCH /api/users/{id} request body. Omitted fields
// stay unchanged; each field is an independent Store transaction, so a
// multi-field patch is not atomic.
type UpdateUserRequest struct {
	DisplayName *string `json:"displayName,omitempty" doc:"New display name"`
	Role        *string `json:"role,omitempty" doc:"New role name"`
	Status      *string `json:"status,omitempty" doc:"Account status: active or disabled"`
	Password    *string `json:"password,omitempty" doc:"New password; bumps auth_version"`
}

type listRolesInput struct{}

type upsertRoleInput struct {
	Name string `path:"name" doc:"Role name"`
	Body UpsertRoleRequest
}

type deleteRoleInput struct {
	Name string `path:"name" doc:"Role name"`
}

type listUsersInput struct{}

type createUserInput struct {
	Body CreateUserRequest
}

type getUserInput struct {
	ID string `path:"id" doc:"User id"`
}

type updateUserInput struct {
	ID   string `path:"id" doc:"User id"`
	Body UpdateUserRequest
}

type deleteUserInput struct {
	ID string `path:"id" doc:"User id"`
}

type listRolesOutput struct {
	Body RolesResponse
}

type upsertRoleOutput struct {
	Body RoleResponse
}

type deleteRoleOutput struct{}

type listUsersOutput struct {
	Body UsersResponse
}

type createUserOutput struct {
	Body UserResponse
}

type getUserOutput struct {
	Body UserResponse
}

type updateUserOutput struct {
	Body UserResponse
}

type deleteUserOutput struct{}

type rbacHandlers struct {
	auth *Auth
}

// rbacErrorStatus maps domain sentinels onto the admin API's HTTP statuses.
var rbacErrorStatus = []struct {
	err     error
	status  int
	message string
}{
	{ErrUserNotFound, http.StatusNotFound, "user not found"},
	{ErrRoleNotFound, http.StatusNotFound, "role not found"},
	{ErrLastAdmin, http.StatusConflict, "cannot remove the last active admin"},
	{ErrBootstrapReactivation, http.StatusConflict, "bootstrap admin cannot be re-activated"},
	{ErrEmailTaken, http.StatusConflict, "email is already registered"},
	{ErrRoleInUse, http.StatusConflict, "role is still used by users or child roles"},
	{ErrRoleCycle, http.StatusBadRequest, "role admin chain contains a cycle"},
	{ErrUnknownRoleAdmin, http.StatusBadRequest, "role admin does not exist"},
	{ErrMultipleRoots, http.StatusBadRequest, "role tree has more than one root"},
	{ErrEmptyRoleName, http.StatusBadRequest, "role name must not be empty"},
	{ErrInvalidEmail, http.StatusBadRequest, "email must not be empty"},
	{ErrInvalidStatus, http.StatusBadRequest, "status must not be empty"},
	{password.ErrInvalidPassword, http.StatusBadRequest, "password must be at most 72 bytes"},
}

func (h *rbacHandlers) register(api huma.API) {
	huma.Register(api, rbacOperation("listRoles", http.MethodGet, "/api/roles",
		ScopeUsersRead, "List roles in the admin tree", http.StatusOK), h.listRoles)
	huma.Register(api, rbacOperation("upsertRole", http.MethodPut, "/api/roles/{name}",
		"", "Create or update a role", http.StatusOK), h.upsertRole)
	huma.Register(api, rbacOperation("deleteRole", http.MethodDelete, "/api/roles/{name}",
		"", "Delete an unused role", http.StatusNoContent), h.deleteRole)
	huma.Register(api, rbacOperation("listUsers", http.MethodGet, "/api/users",
		ScopeUsersRead, "List user accounts", http.StatusOK), h.listUsers)
	huma.Register(api, rbacOperation("createUser", http.MethodPost, "/api/users",
		"", "Create a user account", http.StatusCreated), h.createUser)
	huma.Register(api, rbacOperation("getUser", http.MethodGet, "/api/users/{id}",
		ScopeUsersRead, "Get one user account", http.StatusOK), h.getUser)
	huma.Register(api, rbacOperation("updateUser", http.MethodPatch, "/api/users/{id}",
		"", "Update a user's display name, role, status, or password", http.StatusOK), h.updateUser)
	huma.Register(api, rbacOperation("deleteUser", http.MethodDelete, "/api/users/{id}",
		"", "Delete a user account", http.StatusNoContent), h.deleteUser)
}

func rbacOperation(id, method, path string, scope CapabilityScope, summary string, status int) huma.Operation {
	security := bearerSecurity()
	if scope != "" {
		security = []map[string][]string{{SchemeName: {string(scope)}}}
	}
	return huma.Operation{
		OperationID: id, Method: method, Path: path, Summary: summary,
		Tags:          []string{"users"},
		Security:      security,
		DefaultStatus: status,
	}
}

// rbacError maps a Store error onto a Huma error, logging unexpected failures.
func rbacError(err error) error {
	for _, entry := range rbacErrorStatus {
		if errors.Is(err, entry.err) {
			return huma.NewError(entry.status, entry.message)
		}
	}
	slog.Error("users: admin operation failed", "error", err)
	return huma.Error500InternalServerError("admin operation failed")
}

func rbacActor(ctx context.Context) (User, error) {
	user, ok := httpauth.ActorFromContext[User](ctx)
	if !ok {
		return User{}, huma.Error401Unauthorized("authentication required")
	}
	return user, nil
}

func roleViewOf(role Role) RoleView {
	capabilities := role.Capabilities
	if capabilities == nil {
		capabilities = []string{}
	}
	return RoleView{Name: role.Name, Admin: role.Admin, Capabilities: capabilities}
}

func adminUserViewOf(user User) AdminUserView {
	return AdminUserView{
		ID:          user.ID,
		Email:       user.Email,
		DisplayName: user.DisplayName,
		Role:        user.Role,
		Status:      user.Status,
		AuthVersion: user.AuthVersion,
		Bootstrap:   user.Bootstrap,
		CreatedAt:   user.CreatedAt,
		UpdatedAt:   user.UpdatedAt,
	}
}

func (h *rbacHandlers) listRoles(ctx context.Context, _ *listRolesInput) (*listRolesOutput, error) {
	roles, err := h.auth.store.ListRoles(ctx)
	if err != nil {
		return nil, rbacError(err)
	}
	views := make([]RoleView, 0, len(roles))
	for _, role := range roles {
		views = append(views, roleViewOf(role))
	}
	return &listRolesOutput{Body: RolesResponse{Roles: views}}, nil
}

func (h *rbacHandlers) upsertRole(ctx context.Context, in *upsertRoleInput) (*upsertRoleOutput, error) {
	actor, err := rbacActor(ctx)
	if err != nil {
		return nil, err
	}
	name := strings.TrimSpace(in.Name)
	if name == "" {
		return nil, huma.Error400BadRequest("role name must not be empty")
	}
	parent := strings.TrimSpace(in.Body.Admin)
	if err := h.authorizeRoleUpsert(ctx, actor, name, parent); err != nil {
		return nil, err
	}
	saved, err := h.auth.store.UpsertRole(ctx, Role{
		Name: name, Admin: parent, Capabilities: in.Body.Capabilities,
	})
	if err != nil {
		return nil, rbacError(err)
	}
	if err := h.reloadRoles(ctx); err != nil {
		return nil, err
	}
	return &upsertRoleOutput{Body: RoleResponse{Role: roleViewOf(saved)}}, nil
}

func (h *rbacHandlers) deleteRole(ctx context.Context, in *deleteRoleInput) (*deleteRoleOutput, error) {
	actor, err := rbacActor(ctx)
	if err != nil {
		return nil, err
	}
	name := strings.TrimSpace(in.Name)
	if name == "" {
		return nil, huma.Error400BadRequest("role name must not be empty")
	}
	if err := h.requireManage(actor, name); err != nil {
		return nil, err
	}
	if err := h.auth.store.DeleteRole(ctx, name); err != nil {
		return nil, rbacError(err)
	}
	if err := h.reloadRoles(ctx); err != nil {
		return nil, err
	}
	return &deleteRoleOutput{}, nil
}

// reloadRoles activates a committed role write and surfaces a reload failure.
func (h *rbacHandlers) reloadRoles(ctx context.Context) error {
	if err := h.auth.ReloadRoles(ctx); err != nil {
		slog.Error("users: role change committed but live reload failed", "error", err)
		return huma.Error500InternalServerError("role change committed but live role reload failed")
	}
	return nil
}

func (h *rbacHandlers) listUsers(ctx context.Context, _ *listUsersInput) (*listUsersOutput, error) {
	accounts, err := h.auth.store.ListUsers(ctx)
	if err != nil {
		return nil, rbacError(err)
	}
	views := make([]AdminUserView, 0, len(accounts))
	for _, account := range accounts {
		views = append(views, adminUserViewOf(account))
	}
	return &listUsersOutput{Body: UsersResponse{Users: views}}, nil
}

func (h *rbacHandlers) createUser(ctx context.Context, in *createUserInput) (*createUserOutput, error) {
	actor, err := rbacActor(ctx)
	if err != nil {
		return nil, err
	}
	email := strings.TrimSpace(in.Body.Email)
	if email == "" {
		return nil, huma.Error400BadRequest("email must not be empty")
	}
	if in.Body.Password == "" {
		return nil, huma.Error400BadRequest("password must not be empty")
	}
	role := strings.TrimSpace(in.Body.Role)
	if role == "" {
		return nil, huma.Error400BadRequest("role must not be empty")
	}
	if err := h.requireManage(actor, role); err != nil {
		return nil, err
	}
	hash, err := password.Hash(in.Body.Password)
	if err != nil {
		return nil, rbacError(err)
	}
	created, err := h.auth.store.CreateUser(ctx, CreateUserParams{
		Email: email, DisplayName: in.Body.DisplayName, PasswordHash: hash, Role: role, Actor: actor.ID,
	})
	if err != nil {
		return nil, rbacError(err)
	}
	return &createUserOutput{Body: UserResponse{User: adminUserViewOf(created)}}, nil
}

func (h *rbacHandlers) getUser(ctx context.Context, in *getUserInput) (*getUserOutput, error) {
	user, err := h.auth.store.GetUser(ctx, strings.TrimSpace(in.ID))
	if err != nil {
		return nil, rbacError(err)
	}
	return &getUserOutput{Body: UserResponse{User: adminUserViewOf(user)}}, nil
}

func (h *rbacHandlers) updateUser(ctx context.Context, in *updateUserInput) (*updateUserOutput, error) {
	actor, err := rbacActor(ctx)
	if err != nil {
		return nil, err
	}
	updated, err := h.applyUserPatch(ctx, strings.TrimSpace(in.ID), in.Body, actor)
	if err != nil {
		return nil, err
	}
	return &updateUserOutput{Body: UserResponse{User: adminUserViewOf(updated)}}, nil
}

func (h *rbacHandlers) applyUserPatch(ctx context.Context, id string, patch UpdateUserRequest, actor User) (User, error) {
	if err := validateUserPatch(patch); err != nil {
		return User{}, err
	}
	user, err := h.auth.store.GetUser(ctx, id)
	if err != nil {
		return User{}, rbacError(err)
	}
	if err := h.requireManage(actor, user.Role); err != nil {
		return User{}, err
	}
	if patch.Role != nil {
		if err := h.requireManage(actor, strings.TrimSpace(*patch.Role)); err != nil {
			return User{}, err
		}
	}
	if user, err = h.patchDisplayName(ctx, user, patch.DisplayName, actor.ID); err != nil {
		return User{}, err
	}
	if user, err = h.patchRole(ctx, user, patch.Role, actor.ID); err != nil {
		return User{}, err
	}
	if user, err = h.patchStatus(ctx, user, patch.Status, actor.ID); err != nil {
		return User{}, err
	}
	return h.patchPassword(ctx, user, patch.Password, actor.ID)
}

func validateUserPatch(patch UpdateUserRequest) error {
	if patch.Role != nil && strings.TrimSpace(*patch.Role) == "" {
		return huma.Error400BadRequest("role must not be empty")
	}
	if patch.Status != nil && !validAccountStatus(*patch.Status) {
		return huma.Error400BadRequest("status must be active or disabled")
	}
	if patch.Password != nil && *patch.Password == "" {
		return huma.Error400BadRequest("password must not be empty")
	}
	return nil
}

func validAccountStatus(raw string) bool {
	status := Status(strings.TrimSpace(raw))
	return status == StatusActive || status == StatusDisabled
}

func (h *rbacHandlers) patchDisplayName(ctx context.Context, user User, value *string, actor string) (User, error) {
	if value == nil {
		return user, nil
	}
	updated, err := h.auth.store.UpdateUserDisplayName(ctx, user.ID, *value, actor)
	if err != nil {
		return User{}, rbacError(err)
	}
	return updated, nil
}

func (h *rbacHandlers) patchRole(ctx context.Context, user User, value *string, actor string) (User, error) {
	if value == nil {
		return user, nil
	}
	updated, err := h.auth.store.UpdateUserRole(ctx, user.ID, strings.TrimSpace(*value), actor)
	if err != nil {
		return User{}, rbacError(err)
	}
	return updated, nil
}

func (h *rbacHandlers) patchStatus(ctx context.Context, user User, value *string, actor string) (User, error) {
	if value == nil {
		return user, nil
	}
	updated, err := h.auth.store.UpdateUserStatus(ctx, user.ID, Status(strings.TrimSpace(*value)), actor)
	if err != nil {
		return User{}, rbacError(err)
	}
	return updated, nil
}

func (h *rbacHandlers) patchPassword(ctx context.Context, user User, value *string, actor string) (User, error) {
	if value == nil {
		return user, nil
	}
	hash, err := password.Hash(*value)
	if err != nil {
		return User{}, rbacError(err)
	}
	updated, err := h.auth.store.UpdateUserPassword(ctx, user.ID, hash, actor)
	if err != nil {
		return User{}, rbacError(err)
	}
	return updated, nil
}

func (h *rbacHandlers) deleteUser(ctx context.Context, in *deleteUserInput) (*deleteUserOutput, error) {
	actor, err := rbacActor(ctx)
	if err != nil {
		return nil, err
	}
	user, err := h.auth.store.GetUser(ctx, strings.TrimSpace(in.ID))
	if err != nil {
		return nil, rbacError(err)
	}
	if err := h.requireManage(actor, user.Role); err != nil {
		return nil, err
	}
	if err := h.auth.store.DeleteUser(ctx, strings.TrimSpace(in.ID), actor.ID); err != nil {
		return nil, rbacError(err)
	}
	return &deleteUserOutput{}, nil
}
