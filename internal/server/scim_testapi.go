package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"

	"github.com/mortenskou/idpify/internal/config"
	"github.com/mortenskou/idpify/internal/store"
)

// The test API's provisioning and user endpoints: a pipeline can start a
// sync, provision or deprovision one user, switch a target, read what was
// sent, and create, change and delete users without a browser. Every one
// answers after the requests to the apps were sent.

func (s *Server) provisioningAPIRoutes(mux *http.ServeMux) {
	k := s.requireAPIKey
	mux.HandleFunc("POST /test/provisioning/{target}/sync", k(s.handleTestProvisioningSync))
	mux.HandleFunc("POST /test/provisioning/{target}/users/{username}", k(s.handleTestProvisioningUser(s.provisionOnDemand)))
	mux.HandleFunc("DELETE /test/provisioning/{target}/users/{username}", k(s.handleTestProvisioningUser(s.deprovisionOnDemand)))
	mux.HandleFunc("PATCH /test/provisioning/{target}", k(s.handleTestProvisioningSwitch))
	mux.HandleFunc("GET /test/provisioning/{target}/log", k(s.handleTestProvisioningLog))
	mux.HandleFunc("GET /test/provisioning/{target}", k(s.handleTestProvisioningStatus))
	mux.HandleFunc("POST /test/users", k(s.handleTestUserCreate))
	mux.HandleFunc("PATCH /test/users/{username}", k(s.handleTestUserChange))
	mux.HandleFunc("DELETE /test/users/{username}", k(s.handleTestUserDelete))
	mux.HandleFunc("POST /test/users/{username}/revoke-sessions", k(s.handleTestUserRevokeSessions))
	mux.HandleFunc("POST /test/users/{username}/unlock", k(s.handleTestUserUnlock))
	s.registerTestClientRoutes(mux, k)
}

func testAPIError(w http.ResponseWriter, status int, msg string) {
	writeJSON(w, status, map[string]string{"error": http.StatusText(status), "error_description": msg})
}

// decodeTestBody reads a JSON object into v, refusing unknown fields and
// trailing content. An empty body is allowed when emptyOK.
func decodeTestBody(w http.ResponseWriter, r *http.Request, v any, emptyOK bool) bool {
	b, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 64<<10))
	if err != nil {
		testAPIError(w, http.StatusBadRequest, "reading the body: "+err.Error())
		return false
	}
	if strings.TrimSpace(string(b)) == "" && emptyOK {
		return true
	}
	dec := json.NewDecoder(strings.NewReader(string(b)))
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		testAPIError(w, http.StatusBadRequest, "the body must be a JSON object: "+err.Error())
		return false
	}
	if _, err := dec.Token(); err != io.EOF {
		testAPIError(w, http.StatusBadRequest, "unexpected content after the JSON object")
		return false
	}
	return true
}

// provisioningError answers an error from a provisioning action.
func provisioningError(w http.ResponseWriter, target string, err error) {
	switch {
	case errors.Is(err, store.ErrNotFound):
		testAPIError(w, http.StatusNotFound, fmt.Sprintf("no provisioning target %q", target))
	case errors.Is(err, errTargetOff):
		testAPIError(w, http.StatusConflict, fmt.Sprintf("provisioning target %q is switched off; switch it on with PATCH /test/provisioning/%s", target, target))
	case errors.Is(err, errNoUser):
		testAPIError(w, http.StatusNotFound, "no such user")
	default:
		testAPIError(w, http.StatusInternalServerError, err.Error())
	}
}

func (s *Server) handleTestProvisioningSync(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Restart bool `json:"restart"`
	}
	if !decodeTestBody(w, r, &req, true) {
		return
	}
	target := r.PathValue("target")
	out, err := s.syncTarget(r.Context(), target, req.Restart)
	if err != nil {
		provisioningError(w, target, err)
		return
	}
	writeJSON(w, http.StatusOK, out)
}

func (s *Server) handleTestProvisioningUser(do func(ctx context.Context, target, username string) (scimOutcome, error)) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		target := r.PathValue("target")
		out, err := do(r.Context(), target, r.PathValue("username"))
		if err != nil {
			provisioningError(w, target, err)
			return
		}
		writeJSON(w, http.StatusOK, out)
	}
}

// handleTestProvisioningSwitch switches a target on or off; it sends
// nothing.
func (s *Server) handleTestProvisioningSwitch(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Enabled *bool `json:"enabled"`
	}
	if !decodeTestBody(w, r, &req, false) {
		return
	}
	if req.Enabled == nil {
		testAPIError(w, http.StatusBadRequest, `the body must be {"enabled": true} or {"enabled": false}`)
		return
	}
	id := r.PathValue("target")
	mu := s.targetLock(id)
	mu.Lock()
	defer mu.Unlock()
	t, err := s.store.Target(id)
	if err == nil {
		t.Disabled = !*req.Enabled
		err = s.store.PutTarget(t, false)
	}
	if err != nil {
		provisioningError(w, id, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"target": id, "enabled": *req.Enabled})
}

// handleTestProvisioningStatus is GET /test/provisioning/{target}: the
// target's schedule and quarantine.
func (s *Server) handleTestProvisioningStatus(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("target")
	t, err := s.store.Target(id)
	if err != nil {
		provisioningError(w, id, err)
		return
	}
	writeJSON(w, http.StatusOK, s.provisioningStatus(t))
}

func (s *Server) handleTestProvisioningLog(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("target")
	if _, err := s.store.Target(id); err != nil {
		provisioningError(w, id, err)
		return
	}
	var after int64
	if a := r.URL.Query().Get("after"); a != "" {
		n, err := strconv.ParseInt(a, 10, 64)
		if err != nil {
			testAPIError(w, http.StatusBadRequest, "after must be a sequence number")
			return
		}
		after = n
	}
	writeJSON(w, http.StatusOK, s.scimLog.read(id, after))
}

// testUser is a user in a test API request; in a change, only the fields
// given are applied.
type testUser struct {
	Username *string         `json:"username"`
	Password *string         `json:"password"`
	Email    *string         `json:"email"`
	Name     *string         `json:"name"`
	Groups   *[]string       `json:"groups"`
	Claims   *map[string]any `json:"claims"`
	Disabled *bool           `json:"disabled"`
	Admin    *bool           `json:"admin"`
	// CIBAUserCode sets the user's CIBA user code; "" removes it.
	CIBAUserCode *string `json:"ciba_user_code"`
}

// applier is apply with the server's password hashing.
func (t testUser) applier(hash func(string) (string, error)) func(*store.User) error {
	return func(u *store.User) error { return t.apply(u, hash) }
}

func (t testUser) apply(u *store.User, hash func(string) (string, error)) error {
	if t.Username != nil {
		u.Username = strings.TrimSpace(*t.Username)
	}
	if t.Email != nil {
		u.Email = strings.TrimSpace(*t.Email)
	}
	if t.Name != nil {
		u.Name = strings.TrimSpace(*t.Name)
	}
	if t.Groups != nil {
		u.Groups = dedupe(*t.Groups)
	}
	if t.Claims != nil {
		u.Claims = *t.Claims
	}
	if t.Disabled != nil {
		u.Disabled = *t.Disabled
	}
	if t.Admin != nil {
		u.Admin = *t.Admin
	}
	if t.Password != nil && *t.Password != "" {
		h, err := hash(*t.Password)
		if err != nil {
			return err
		}
		u.PasswordHash = h
	}
	if t.CIBAUserCode != nil {
		if err := config.CheckCIBAUserCode(*t.CIBAUserCode); err != nil {
			return err
		}
		u.CIBAUserCodeHash = ""
		if *t.CIBAUserCode != "" {
			h, err := hash(*t.CIBAUserCode)
			if err != nil {
				return err
			}
			u.CIBAUserCodeHash = h
		}
	}
	return nil
}

type testUserAnswer struct {
	ID           string        `json:"id"`
	Username     string        `json:"username"`
	Provisioning []scimOutcome `json:"provisioning"`
}

func (s *Server) testUserChanged(ctx context.Context, w http.ResponseWriter, status int, u *store.User, trigger string) {
	out := s.provisionUser(ctx, trigger, u.ID)
	if out == nil {
		out = []scimOutcome{}
	}
	writeJSON(w, status, testUserAnswer{ID: u.ID, Username: u.Username, Provisioning: out})
}

// userStoreError answers a refused user change.
func userStoreError(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, store.ErrExists):
		testAPIError(w, http.StatusConflict, "a user with that username already exists")
	case errors.Is(err, store.ErrNotFound):
		testAPIError(w, http.StatusNotFound, "no such user")
	default:
		testAPIError(w, http.StatusBadRequest, err.Error())
	}
}

func (s *Server) handleTestUserCreate(w http.ResponseWriter, r *http.Request) {
	var req testUser
	if !decodeTestBody(w, r, &req, false) {
		return
	}
	u := &store.User{}
	if err := req.apply(u, s.hashPassword); err != nil {
		userStoreError(w, err)
		return
	}
	created, err := s.store.CreateUser(u)
	if err != nil {
		userStoreError(w, err)
		return
	}
	s.testUserChanged(r.Context(), w, http.StatusCreated, created, trigUserCreated)
}

func (s *Server) handleTestUserChange(w http.ResponseWriter, r *http.Request) {
	var req testUser
	if !decodeTestBody(w, r, &req, false) {
		return
	}
	u, err := s.store.UserByUsername(r.PathValue("username"))
	if err != nil {
		userStoreError(w, store.ErrNotFound)
		return
	}
	if u.Managed {
		testAPIError(w, http.StatusBadRequest, "the configured admin is set in the configuration file and cannot be changed here")
		return
	}
	updated, err := s.store.UpdateUser(u.ID, req.applier(s.hashPassword))
	if err != nil {
		userStoreError(w, err)
		return
	}
	if updated.Disabled {
		s.revokeUserSessions(r.Context(), u.ID, false)
	}
	// A password set here is an administrator's change, as on the admin
	// form.
	if req.Password != nil && *req.Password != "" {
		s.revokeOnPasswordChange(u.ID, false)
		s.endPasswordSessions(r.Context(), u.ID, "")
	}
	s.testUserChanged(r.Context(), w, http.StatusOK, updated, trigUserUpdated)
}

func (s *Server) handleTestUserDelete(w http.ResponseWriter, r *http.Request) {
	u, err := s.store.UserByUsername(r.PathValue("username"))
	if err != nil {
		userStoreError(w, store.ErrNotFound)
		return
	}
	if u.Managed {
		testAPIError(w, http.StatusBadRequest, "the configured admin cannot be deleted")
		return
	}
	if err := s.store.DeleteUser(u.ID); err != nil {
		userStoreError(w, err)
		return
	}
	s.revokeUserSessions(r.Context(), u.ID, true)
	s.testUserChanged(r.Context(), w, http.StatusOK, u, trigUserDeleted)
}
