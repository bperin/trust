// Package httpauthadmin serves an embeddable admin UI and JSON API for managing roles and capabilities.
package httpauthadmin

import (
	"bytes"
	"context"
	"embed"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"slices"
	"strings"

	"github.com/bperin/trust/auth/httpauth"
)

// Store is the consumer-supplied role persistence; trust stays stateless.
type Store interface {
	ListRoles(ctx context.Context) ([]httpauth.Role, error)
	UpsertRole(ctx context.Context, role httpauth.Role) error
	DeleteRole(ctx context.Context, name string) error
}

//go:embed ui/index.html
var uiFS embed.FS

// NewAdminHandler returns an http.Handler serving the embedded admin UI and the /api/roles endpoints.
func NewAdminHandler(store Store, catalog httpauth.CapabilityCatalog) http.Handler {
	admin := &adminHandler{store: store, catalog: catalogCapabilities(catalog)}
	mux := http.NewServeMux()
	if store == nil {
		mux.HandleFunc("/", func(w http.ResponseWriter, _ *http.Request) {
			writeError(w, http.StatusServiceUnavailable, "role store is not configured")
		})
		return mux
	}
	mux.HandleFunc("GET /{$}", admin.handleIndex)
	mux.HandleFunc("GET /api/roles", admin.handleListRoles)
	mux.HandleFunc("PUT /api/roles", admin.handleUpsertRole)
	mux.HandleFunc("DELETE /api/roles/{name}", admin.handleDeleteRole)
	return mux
}

type adminHandler struct {
	store   Store
	catalog []string
}

func (h *adminHandler) handleIndex(w http.ResponseWriter, _ *http.Request) {
	page, err := uiFS.ReadFile("ui/index.html")
	if err != nil {
		writeError(w, http.StatusInternalServerError, "embedded admin UI is unavailable")
		return
	}
	catalog, err := json.Marshal(h.catalog)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "encoding capability catalog failed")
		return
	}
	page = bytes.Replace(page, []byte("/*__CATALOG__*/[]"), catalog, 1)
	writeBody(w, "text/html; charset=utf-8", http.StatusOK, page)
}

func (h *adminHandler) handleListRoles(w http.ResponseWriter, r *http.Request) {
	roles, err := h.store.ListRoles(r.Context())
	if err != nil {
		writeError(w, http.StatusInternalServerError, "listing roles failed")
		return
	}
	writeJSON(w, http.StatusOK, normalizeRoles(roles))
}

func (h *adminHandler) handleUpsertRole(w http.ResponseWriter, r *http.Request) {
	role, err := decodeRole(w, r)
	if err != nil {
		var tooLarge *http.MaxBytesError
		if errors.As(err, &tooLarge) {
			writeError(w, http.StatusRequestEntityTooLarge, "role JSON is too large")
			return
		}
		writeError(w, http.StatusBadRequest, "invalid role JSON: "+err.Error())
		return
	}
	role = normalizeRole(role)
	if role.Name == "" {
		writeError(w, http.StatusBadRequest, httpauth.ErrEmptyRoleName.Error())
		return
	}
	existing, err := h.store.ListRoles(r.Context())
	if err != nil {
		writeError(w, http.StatusInternalServerError, "listing roles failed")
		return
	}
	if err := validateRoleUpsert(normalizeRoles(existing), role); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	if err := h.store.UpsertRole(r.Context(), role); err != nil {
		writeError(w, http.StatusInternalServerError, "saving role failed")
		return
	}
	writeJSON(w, http.StatusOK, role)
}

func (h *adminHandler) handleDeleteRole(w http.ResponseWriter, r *http.Request) {
	name := strings.TrimSpace(r.PathValue("name"))
	if name == "" {
		writeError(w, http.StatusBadRequest, "role name is required")
		return
	}
	roles, err := h.store.ListRoles(r.Context())
	if err != nil {
		writeError(w, http.StatusInternalServerError, "listing roles failed")
		return
	}
	if !slices.ContainsFunc(roles, func(role httpauth.Role) bool {
		return strings.TrimSpace(role.Name) == name
	}) {
		writeError(w, http.StatusNotFound, "role not found: "+name)
		return
	}
	if err := h.store.DeleteRole(r.Context(), name); err != nil {
		writeError(w, http.StatusInternalServerError, "deleting role failed")
		return
	}
	writeBody(w, "", http.StatusNoContent, nil)
}

func validateRoleUpsert(existing []httpauth.Role, role httpauth.Role) error {
	candidate := replaceRole(existing, role)
	if _, err := httpauth.NewRoleSet(candidate); err != nil {
		// An already-broken tree cannot be judged as a whole; accept the upsert so operators can repair it.
		if _, baseErr := httpauth.NewRoleSet(existing); baseErr != nil {
			return nil
		}
		return err
	}
	return nil
}

func replaceRole(existing []httpauth.Role, role httpauth.Role) []httpauth.Role {
	candidate := make([]httpauth.Role, 0, len(existing)+1)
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

func normalizeRoles(roles []httpauth.Role) []httpauth.Role {
	normalized := make([]httpauth.Role, len(roles))
	for i, role := range roles {
		normalized[i] = normalizeRole(role)
	}
	return normalized
}

func normalizeRole(role httpauth.Role) httpauth.Role {
	role.Name = strings.TrimSpace(role.Name)
	role.Admin = strings.TrimSpace(role.Admin)
	capabilities := make([]string, 0, len(role.Capabilities))
	seen := make(map[string]bool, len(role.Capabilities))
	for _, raw := range role.Capabilities {
		capability := strings.TrimSpace(raw)
		if capability == "" || seen[capability] {
			continue
		}
		seen[capability] = true
		capabilities = append(capabilities, capability)
	}
	slices.Sort(capabilities)
	role.Capabilities = capabilities
	return role
}

func catalogCapabilities(catalog httpauth.CapabilityCatalog) []string {
	capabilities := make([]string, 0, len(catalog))
	for capability := range catalog {
		capabilities = append(capabilities, capability.Namespace+":"+capability.Name)
	}
	slices.Sort(capabilities)
	return slices.Compact(capabilities)
}

func decodeRole(w http.ResponseWriter, r *http.Request) (httpauth.Role, error) {
	var role httpauth.Role
	decoder := json.NewDecoder(http.MaxBytesReader(w, r.Body, 64<<10))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&role); err != nil {
		return role, err
	}
	if err := decoder.Decode(&struct{}{}); !errors.Is(err, io.EOF) {
		return role, errors.New("body must contain exactly one JSON object")
	}
	return role, nil
}

func writeJSON(w http.ResponseWriter, status int, value any) {
	body, err := json.Marshal(value)
	if err != nil {
		http.Error(w, "encoding response failed", http.StatusInternalServerError)
		return
	}
	writeBody(w, "application/json; charset=utf-8", status, append(body, '\n'))
}

func writeError(w http.ResponseWriter, status int, message string) {
	writeJSON(w, status, map[string]string{"error": message})
}

func writeBody(w http.ResponseWriter, contentType string, status int, body []byte) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	if contentType != "" {
		w.Header().Set("Content-Type", contentType)
	}
	w.WriteHeader(status)
	if len(body) > 0 {
		_, _ = w.Write(body)
	}
}
