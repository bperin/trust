package httpauthadmin

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"reflect"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/bperin/trust/auth/httpauth"
)

type memoryStore struct {
	mu        sync.Mutex
	roles     map[string]httpauth.Role
	listErr   error
	upsertErr error
	deleteErr error
}

func newMemoryStore(seed ...httpauth.Role) *memoryStore {
	store := &memoryStore{roles: make(map[string]httpauth.Role, len(seed))}
	for _, role := range seed {
		store.roles[role.Name] = cloneRole(role)
	}
	return store
}

func cloneRole(role httpauth.Role) httpauth.Role {
	role.Capabilities = slices.Clone(role.Capabilities)
	return role
}

func (s *memoryStore) ListRoles(context.Context) ([]httpauth.Role, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.listErr != nil {
		return nil, s.listErr
	}
	return s.listLocked(), nil
}

func (s *memoryStore) UpsertRole(_ context.Context, role httpauth.Role) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.upsertErr != nil {
		return s.upsertErr
	}
	s.roles[role.Name] = cloneRole(role)
	return nil
}

func (s *memoryStore) DeleteRole(_ context.Context, name string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.deleteErr != nil {
		return s.deleteErr
	}
	delete(s.roles, name)
	return nil
}

func (s *memoryStore) listLocked() []httpauth.Role {
	names := make([]string, 0, len(s.roles))
	for name := range s.roles {
		names = append(names, name)
	}
	slices.Sort(names)
	roles := make([]httpauth.Role, 0, len(names))
	for _, name := range names {
		roles = append(roles, cloneRole(s.roles[name]))
	}
	return roles
}

func (s *memoryStore) snapshot() []httpauth.Role {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.listLocked()
}

func testRole(name, admin string, capabilities ...string) httpauth.Role {
	if capabilities == nil {
		capabilities = []string{}
	}
	return httpauth.Role{Name: name, Admin: admin, Capabilities: capabilities}
}

func doRequest(handler http.Handler, method, target, body string) *httptest.ResponseRecorder {
	var reader io.Reader
	if body != "" {
		reader = strings.NewReader(body)
	}
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, httptest.NewRequest(method, target, reader))
	return rec
}

func decodeRoles(t *testing.T, rec *httptest.ResponseRecorder) []httpauth.Role {
	t.Helper()
	var roles []httpauth.Role
	if err := json.Unmarshal(rec.Body.Bytes(), &roles); err != nil {
		t.Fatalf("decode roles from %q: %v", rec.Body.String(), err)
	}
	if roles == nil {
		return []httpauth.Role{}
	}
	return roles
}

func requireRoles(t *testing.T, got, want []httpauth.Role) {
	t.Helper()
	if !reflect.DeepEqual(got, want) {
		t.Errorf("roles got %#v, want %#v", got, want)
	}
}

func errorBody(t *testing.T, rec *httptest.ResponseRecorder) string {
	t.Helper()
	var payload struct {
		Error string `json:"error"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &payload); err != nil {
		t.Fatalf("decode error body %q: %v", rec.Body.String(), err)
	}
	return payload.Error
}

func TestAdminHandlerServesEmbeddedIndex(t *testing.T) {
	t.Parallel()

	raw, err := uiFS.ReadFile("ui/index.html")
	if err != nil {
		t.Fatalf("read embedded UI: %v", err)
	}
	page := func(catalogJSON string) string {
		return strings.Replace(string(raw), "/*__CATALOG__*/[]", catalogJSON, 1)
	}
	catalog := httpauth.CapabilityCatalog{
		{Namespace: "story", Name: "read"}:   {},
		{Namespace: "story", Name: "write"}:  {},
		{Namespace: "billing", Name: "read"}: {},
	}

	tests := []struct {
		name            string
		method          string
		target          string
		catalog         httpauth.CapabilityCatalog
		wantStatus      int
		wantContentType string
		wantBody        string
	}{
		{name: "root serves embedded html with sorted catalog", method: http.MethodGet, target: "/", catalog: catalog, wantStatus: http.StatusOK,
			wantContentType: "text/html; charset=utf-8", wantBody: page(`["billing:read","story:read","story:write"]`)},
		{name: "root serves embedded html with empty catalog", method: http.MethodGet, target: "/", wantStatus: http.StatusOK,
			wantContentType: "text/html; charset=utf-8", wantBody: page(`[]`)},
		{name: "unknown path is not found", method: http.MethodGet, target: "/missing", wantStatus: http.StatusNotFound},
		{name: "wrong method on roles collection is rejected", method: http.MethodPost, target: "/api/roles", wantStatus: http.StatusMethodNotAllowed},
		{name: "wrong method on role item is rejected", method: http.MethodPatch, target: "/api/roles/editor", wantStatus: http.StatusMethodNotAllowed},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			rec := doRequest(NewAdminHandler(newMemoryStore(), tc.catalog), tc.method, tc.target, "")
			if got, want := rec.Code, tc.wantStatus; got != want {
				t.Fatalf("status got %d, want %d (body %q)", got, want, rec.Body.String())
			}
			if tc.wantContentType == "" {
				return
			}
			if got, want := rec.Header().Get("Content-Type"), tc.wantContentType; got != want {
				t.Errorf("Content-Type got %q, want %q", got, want)
			}
			if got, want := rec.Header().Get("Cache-Control"), "no-store"; got != want {
				t.Errorf("Cache-Control got %q, want %q", got, want)
			}
			if got, want := rec.Header().Get("X-Content-Type-Options"), "nosniff"; got != want {
				t.Errorf("X-Content-Type-Options got %q, want %q", got, want)
			}
			if got, want := rec.Body.String(), tc.wantBody; got != want {
				t.Errorf("body got %d bytes, want %d bytes", len(got), len(want))
			}
			if strings.Contains(rec.Body.String(), "/*__CATALOG__*/") {
				t.Errorf("body got an unreplaced catalog marker, want the injected catalog")
			}
		})
	}
}

func TestAdminHandlerUpsertRoundTrip(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name      string
		seed      []httpauth.Role
		body      string
		wantRole  httpauth.Role
		wantRoles []httpauth.Role
	}{
		{
			name:      "root role with capabilities",
			body:      `{"Name":"admin","Admin":"","Capabilities":["story:read","story:write"]}`,
			wantRole:  testRole("admin", "", "story:read", "story:write"),
			wantRoles: []httpauth.Role{testRole("admin", "", "story:read", "story:write")},
		},
		{
			name:      "child role with admin",
			seed:      []httpauth.Role{testRole("admin", "")},
			body:      `{"Name":"editor","Admin":"admin","Capabilities":["story:write"]}`,
			wantRole:  testRole("editor", "admin", "story:write"),
			wantRoles: []httpauth.Role{testRole("admin", ""), testRole("editor", "admin", "story:write")},
		},
		{
			name:      "name and capabilities are normalized",
			seed:      []httpauth.Role{testRole("admin", "")},
			body:      `{"Name":"  editor  ","Admin":" admin ","Capabilities":["story:write"," story:read ","story:write",""]}`,
			wantRole:  testRole("editor", "admin", "story:read", "story:write"),
			wantRoles: []httpauth.Role{testRole("admin", ""), testRole("editor", "admin", "story:read", "story:write")},
		},
		{
			name:      "missing capabilities round-trip as an empty array",
			seed:      []httpauth.Role{testRole("admin", "")},
			body:      `{"Name":"viewer","Admin":"admin","Capabilities":null}`,
			wantRole:  testRole("viewer", "admin"),
			wantRoles: []httpauth.Role{testRole("admin", ""), testRole("viewer", "admin")},
		},
		{
			name:      "upsert replaces an existing role",
			seed:      []httpauth.Role{testRole("admin", ""), testRole("viewer", "admin", "story:read")},
			body:      `{"Name":"viewer","Admin":"admin","Capabilities":["billing:read"]}`,
			wantRole:  testRole("viewer", "admin", "billing:read"),
			wantRoles: []httpauth.Role{testRole("admin", ""), testRole("viewer", "admin", "billing:read")},
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			handler := NewAdminHandler(newMemoryStore(tc.seed...), nil)

			put := doRequest(handler, http.MethodPut, "/api/roles", tc.body)
			if got, want := put.Code, http.StatusOK; got != want {
				t.Fatalf("PUT status got %d, want %d (body %q)", got, want, put.Body.String())
			}
			if got, want := put.Header().Get("Content-Type"), "application/json; charset=utf-8"; got != want {
				t.Errorf("PUT Content-Type got %q, want %q", got, want)
			}
			var gotRole httpauth.Role
			if err := json.Unmarshal(put.Body.Bytes(), &gotRole); err != nil {
				t.Fatalf("decode PUT response %q: %v", put.Body.String(), err)
			}
			if !reflect.DeepEqual(gotRole, tc.wantRole) {
				t.Errorf("PUT role got %#v, want %#v", gotRole, tc.wantRole)
			}
			if got := put.Body.String(); strings.Contains(got, `"Capabilities":null`) {
				t.Errorf("PUT body got %q, want a JSON array for Capabilities", got)
			}

			list := doRequest(handler, http.MethodGet, "/api/roles", "")
			if got, want := list.Code, http.StatusOK; got != want {
				t.Fatalf("GET status got %d, want %d", got, want)
			}
			if got, want := list.Header().Get("Content-Type"), "application/json; charset=utf-8"; got != want {
				t.Errorf("GET Content-Type got %q, want %q", got, want)
			}
			requireRoles(t, decodeRoles(t, list), tc.wantRoles)
		})
	}
}

func TestAdminHandlerDeleteRole(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name       string
		seed       []httpauth.Role
		target     string
		wantStatus int
		wantRoles  []httpauth.Role
	}{
		{name: "deletes a leaf role", seed: []httpauth.Role{testRole("admin", ""), testRole("editor", "admin", "story:write")},
			target: "/api/roles/editor", wantStatus: http.StatusNoContent, wantRoles: []httpauth.Role{testRole("admin", "")}},
		{name: "deletes the root role", seed: []httpauth.Role{testRole("admin", "")},
			target: "/api/roles/admin", wantStatus: http.StatusNoContent, wantRoles: []httpauth.Role{}},
		{name: "returns 404 for an unknown role", seed: []httpauth.Role{testRole("admin", "")},
			target: "/api/roles/ghost", wantStatus: http.StatusNotFound, wantRoles: []httpauth.Role{testRole("admin", "")}},
		{name: "url-decodes escaped role names", seed: []httpauth.Role{testRole("admin", ""), testRole("ops team/lead", "admin")},
			target: "/api/roles/ops%20team%2Flead", wantStatus: http.StatusNoContent, wantRoles: []httpauth.Role{testRole("admin", "")}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			handler := NewAdminHandler(newMemoryStore(tc.seed...), nil)
			rec := doRequest(handler, http.MethodDelete, tc.target, "")
			if got, want := rec.Code, tc.wantStatus; got != want {
				t.Fatalf("DELETE status got %d, want %d (body %q)", got, want, rec.Body.String())
			}
			if tc.wantStatus == http.StatusNoContent && rec.Body.Len() != 0 {
				t.Errorf("204 body got %q, want empty", rec.Body.String())
			}
			list := doRequest(handler, http.MethodGet, "/api/roles", "")
			if got, want := list.Code, http.StatusOK; got != want {
				t.Fatalf("GET status got %d, want %d", got, want)
			}
			if len(tc.wantRoles) == 0 {
				if got, want := strings.TrimSpace(list.Body.String()), "[]"; got != want {
					t.Errorf("empty roles body got %q, want %q", got, want)
				}
			}
			requireRoles(t, decodeRoles(t, list), tc.wantRoles)
		})
	}
}

func TestAdminHandlerUpsertValidation(t *testing.T) {
	t.Parallel()

	validTree := []httpauth.Role{testRole("admin", ""), testRole("editor", "admin"), testRole("writer", "editor")}
	validTreeWant := []httpauth.Role{testRole("admin", ""), testRole("editor", "admin"), testRole("writer", "editor")}
	oversized := `{"Name":"` + strings.Repeat("a", 70<<10) + `"}`

	tests := []struct {
		name       string
		seed       []httpauth.Role
		body       string
		wantStatus int
		wantError  string
		wantRoles  []httpauth.Role
	}{
		{name: "rejects malformed json", seed: validTree, body: `{"Name":`, wantStatus: http.StatusBadRequest, wantError: "invalid role JSON", wantRoles: validTreeWant},
		{name: "rejects an empty body", seed: validTree, body: "", wantStatus: http.StatusBadRequest, wantError: "invalid role JSON", wantRoles: validTreeWant},
		{name: "rejects a non-object body", seed: validTree, body: `[]`, wantStatus: http.StatusBadRequest, wantError: "invalid role JSON", wantRoles: validTreeWant},
		{name: "rejects an unknown field", seed: validTree, body: `{"Name":"viewer","Admin":"admin","Extra":true}`, wantStatus: http.StatusBadRequest, wantError: "unknown field", wantRoles: validTreeWant},
		{name: "rejects trailing json", seed: validTree, body: `{"Name":"viewer","Admin":"admin"}{"Name":"other"}`, wantStatus: http.StatusBadRequest, wantError: "exactly one JSON object", wantRoles: validTreeWant},
		{name: "rejects an empty role name", seed: validTree, body: `{"Name":"   ","Admin":"admin"}`, wantStatus: http.StatusBadRequest, wantError: httpauth.ErrEmptyRoleName.Error(), wantRoles: validTreeWant},
		{name: "rejects a null body", seed: validTree, body: `null`, wantStatus: http.StatusBadRequest, wantError: httpauth.ErrEmptyRoleName.Error(), wantRoles: validTreeWant},
		{name: "rejects an unknown admin in a valid tree", seed: validTree, body: `{"Name":"viewer","Admin":"ghost"}`, wantStatus: http.StatusBadRequest, wantError: httpauth.ErrUnknownRoleAdmin.Error(), wantRoles: validTreeWant},
		{name: "rejects a second root in a valid tree", seed: validTree, body: `{"Name":"viewer"}`, wantStatus: http.StatusBadRequest, wantError: httpauth.ErrMultipleRoots.Error(), wantRoles: validTreeWant},
		{name: "rejects an admin cycle in a valid tree", seed: validTree, body: `{"Name":"admin","Admin":"writer"}`, wantStatus: http.StatusBadRequest, wantError: httpauth.ErrRoleCycle.Error(), wantRoles: validTreeWant},
		{name: "rejects a self-administered role", seed: validTree, body: `{"Name":"admin","Admin":"admin"}`, wantStatus: http.StatusBadRequest, wantError: httpauth.ErrRoleCycle.Error(), wantRoles: validTreeWant},
		{name: "rejects an oversized body", seed: validTree, body: oversized, wantStatus: http.StatusRequestEntityTooLarge, wantError: "too large", wantRoles: validTreeWant},
		{name: "accepts the first role while the tree is incomplete", body: `{"Name":"viewer","Admin":"admin"}`, wantStatus: http.StatusOK,
			wantRoles: []httpauth.Role{testRole("viewer", "admin")}},
		{name: "accepts a repair upsert while the tree is broken", seed: []httpauth.Role{testRole("editor", "admin")}, body: `{"Name":"admin"}`, wantStatus: http.StatusOK,
			wantRoles: []httpauth.Role{testRole("admin", ""), testRole("editor", "admin")}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			handler := NewAdminHandler(newMemoryStore(tc.seed...), nil)
			rec := doRequest(handler, http.MethodPut, "/api/roles", tc.body)
			if got, want := rec.Code, tc.wantStatus; got != want {
				t.Fatalf("PUT status got %d, want %d (body %q)", got, want, rec.Body.String())
			}
			if tc.wantError != "" {
				if got, want := errorBody(t, rec), tc.wantError; !strings.Contains(got, want) {
					t.Errorf("error got %q, want contains %q", got, want)
				}
			}
			list := doRequest(handler, http.MethodGet, "/api/roles", "")
			if got, want := list.Code, http.StatusOK; got != want {
				t.Fatalf("GET status got %d, want %d", got, want)
			}
			requireRoles(t, decodeRoles(t, list), tc.wantRoles)
		})
	}
}

func TestAdminHandlerStoreErrors(t *testing.T) {
	t.Parallel()

	errBoom := errors.New("store exploded")
	tests := []struct {
		name       string
		nilStore   bool
		seed       []httpauth.Role
		listErr    error
		upsertErr  error
		deleteErr  error
		method     string
		target     string
		body       string
		wantStatus int
		wantError  string
	}{
		{name: "list roles failure", listErr: errBoom, method: http.MethodGet, target: "/api/roles", wantStatus: http.StatusInternalServerError, wantError: "listing roles failed"},
		{name: "upsert list failure", listErr: errBoom, method: http.MethodPut, target: "/api/roles", body: `{"Name":"admin"}`, wantStatus: http.StatusInternalServerError, wantError: "listing roles failed"},
		{name: "upsert store failure", seed: []httpauth.Role{testRole("admin", "")}, upsertErr: errBoom, method: http.MethodPut, target: "/api/roles", body: `{"Name":"editor","Admin":"admin"}`, wantStatus: http.StatusInternalServerError, wantError: "saving role failed"},
		{name: "delete list failure", seed: []httpauth.Role{testRole("admin", "")}, listErr: errBoom, method: http.MethodDelete, target: "/api/roles/admin", wantStatus: http.StatusInternalServerError, wantError: "listing roles failed"},
		{name: "delete store failure", seed: []httpauth.Role{testRole("admin", "")}, deleteErr: errBoom, method: http.MethodDelete, target: "/api/roles/admin", wantStatus: http.StatusInternalServerError, wantError: "deleting role failed"},
		{name: "nil store serves 503 for the UI", nilStore: true, method: http.MethodGet, target: "/", wantStatus: http.StatusServiceUnavailable, wantError: "store is not configured"},
		{name: "nil store serves 503 for the roles list", nilStore: true, method: http.MethodGet, target: "/api/roles", wantStatus: http.StatusServiceUnavailable, wantError: "store is not configured"},
		{name: "nil store serves 503 for upsert", nilStore: true, method: http.MethodPut, target: "/api/roles", body: `{"Name":"admin"}`, wantStatus: http.StatusServiceUnavailable, wantError: "store is not configured"},
		{name: "nil store serves 503 for delete", nilStore: true, method: http.MethodDelete, target: "/api/roles/admin", wantStatus: http.StatusServiceUnavailable, wantError: "store is not configured"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			var handler http.Handler
			if tc.nilStore {
				handler = NewAdminHandler(nil, nil)
			} else {
				seed := tc.seed
				if seed == nil {
					seed = []httpauth.Role{}
				}
				store := newMemoryStore(seed...)
				store.listErr, store.upsertErr, store.deleteErr = tc.listErr, tc.upsertErr, tc.deleteErr
				handler = NewAdminHandler(store, nil)
				t.Cleanup(func() { requireRoles(t, store.snapshot(), seed) })
			}
			rec := doRequest(handler, tc.method, tc.target, tc.body)
			if got, want := rec.Code, tc.wantStatus; got != want {
				t.Fatalf("status got %d, want %d (body %q)", got, want, rec.Body.String())
			}
			if got, want := errorBody(t, rec), tc.wantError; !strings.Contains(got, want) {
				t.Errorf("error got %q, want contains %q", got, want)
			}
		})
	}
}

func TestAdminHandlerInstancesDoNotShareState(t *testing.T) {
	t.Parallel()

	first := NewAdminHandler(newMemoryStore(testRole("admin", "")), nil)
	second := NewAdminHandler(newMemoryStore(testRole("viewer", "")), nil)
	steps := []struct {
		name       string
		handler    http.Handler
		method     string
		target     string
		body       string
		wantStatus int
		wantRoles  []httpauth.Role
	}{
		{name: "first handler reads its own store", handler: first, method: http.MethodGet, target: "/api/roles", wantStatus: http.StatusOK, wantRoles: []httpauth.Role{testRole("admin", "")}},
		{name: "second handler reads its own store", handler: second, method: http.MethodGet, target: "/api/roles", wantStatus: http.StatusOK, wantRoles: []httpauth.Role{testRole("viewer", "")}},
		{name: "write through the first handler", handler: first, method: http.MethodPut, target: "/api/roles", body: `{"Name":"editor","Admin":"admin"}`, wantStatus: http.StatusOK, wantRoles: []httpauth.Role{testRole("admin", ""), testRole("editor", "admin")}},
		{name: "second handler stays unaffected", handler: second, method: http.MethodGet, target: "/api/roles", wantStatus: http.StatusOK, wantRoles: []httpauth.Role{testRole("viewer", "")}},
	}
	for _, step := range steps {
		t.Run(step.name, func(t *testing.T) {
			rec := doRequest(step.handler, step.method, step.target, step.body)
			if got, want := rec.Code, step.wantStatus; got != want {
				t.Fatalf("status got %d, want %d (body %q)", got, want, rec.Body.String())
			}
			list := doRequest(step.handler, http.MethodGet, "/api/roles", "")
			if got, want := list.Code, http.StatusOK; got != want {
				t.Fatalf("GET status got %d, want %d", got, want)
			}
			requireRoles(t, decodeRoles(t, list), step.wantRoles)
		})
	}
}

func TestAdminHandlerTreeRepair(t *testing.T) {
	t.Parallel()

	seed := []httpauth.Role{testRole("admin", ""), testRole("editor", "admin", "story:read")}
	handler := NewAdminHandler(newMemoryStore(seed...), nil)
	steps := []struct {
		name       string
		method     string
		target     string
		body       string
		wantStatus int
		wantRoles  []httpauth.Role
	}{
		{name: "deleting the root leaves the tree broken", method: http.MethodDelete, target: "/api/roles/admin", wantStatus: http.StatusNoContent,
			wantRoles: []httpauth.Role{testRole("editor", "admin", "story:read")}},
		{name: "promoting the orphan is accepted while the tree is broken", method: http.MethodPut, target: "/api/roles", body: `{"Name":"editor","Admin":"","Capabilities":["story:read"]}`, wantStatus: http.StatusOK, wantRoles: []httpauth.Role{testRole("editor", "", "story:read")}},
		{name: "validation resumes once the tree is whole", method: http.MethodPut, target: "/api/roles", body: `{"Name":"viewer","Admin":"ghost"}`, wantStatus: http.StatusBadRequest, wantRoles: []httpauth.Role{testRole("editor", "", "story:read")}},
		{name: "valid edits are accepted after repair", method: http.MethodPut, target: "/api/roles",
			body: `{"Name":"viewer","Admin":"editor"}`, wantStatus: http.StatusOK,
			wantRoles: []httpauth.Role{testRole("editor", "", "story:read"), testRole("viewer", "editor")}},
	}
	for _, step := range steps {
		t.Run(step.name, func(t *testing.T) {
			rec := doRequest(handler, step.method, step.target, step.body)
			if got, want := rec.Code, step.wantStatus; got != want {
				t.Fatalf("status got %d, want %d (body %q)", got, want, rec.Body.String())
			}
			list := doRequest(handler, http.MethodGet, "/api/roles", "")
			if got, want := list.Code, http.StatusOK; got != want {
				t.Fatalf("GET status got %d, want %d", got, want)
			}
			requireRoles(t, decodeRoles(t, list), step.wantRoles)
		})
	}
}
