package server

import (
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/mortenskou/idpify/internal/config"
	"github.com/mortenskou/idpify/internal/store"
)

// The admin section for rate limits (ratelimit.go): a list with a "Remove"
// button per limit and "Remove all", and a form to add one.

// rateLimitForm is what the rate limit pages show: the limits in effect,
// the choices, and the values of a form that was refused.
type rateLimitForm struct {
	Limits  []activeRateLimit
	Roles   []option
	Clients []option
	R       config.RateLimit
	// Limit and Window as typed, so a refused form shows them again.
	Limit, Window string
}

func (s *Server) newRateLimitForm(r config.RateLimit) *rateLimitForm {
	f := &rateLimitForm{Limits: s.listRateLimits(), R: r}
	for _, role := range config.OutageRoles {
		f.Roles = append(f.Roles, option{Value: role, Label: outageRoleLabels[role]})
	}
	for _, c := range s.store.Clients() {
		f.Clients = append(f.Clients, option{Value: c.ID, Label: displayName(c.Name, c.ID)})
	}
	return f
}

// RoleOn reports whether the form has role checked.
func (f *rateLimitForm) RoleOn(role string) bool { return slices.Contains(f.R.Endpoints, role) }

func (s *Server) handleAdminRateLimits(w http.ResponseWriter, r *http.Request, sess *Session, u *store.User) {
	s.render(w, 200, "admin_rate_limits", s.adminPage(r, sess, u, "rate-limits", "Rate limits", s.newRateLimitForm(config.RateLimit{})))
}

func (s *Server) handleAdminRateLimitForm(w http.ResponseWriter, r *http.Request, sess *Session, u *store.User) {
	f := s.newRateLimitForm(config.RateLimit{})
	f.Limit, f.Window = "60", "1m"
	s.render(w, 200, "admin_rate_limit", s.adminPage(r, sess, u, "rate-limits", "New rate limit", f))
}

func (s *Server) handleAdminRateLimitAdd(w http.ResponseWriter, r *http.Request, sess *Session, u *store.User) {
	form := r.PostForm
	rl := config.RateLimit{Endpoints: form["endpoints"], ClientID: form.Get("client_id")}
	f := s.newRateLimitForm(rl)
	f.Limit, f.Window = strings.TrimSpace(form.Get("limit")), strings.TrimSpace(form.Get("window"))
	errMsg := ""
	if n, err := strconv.Atoi(f.Limit); err != nil {
		errMsg = "Requests must be a whole number, such as 60."
	} else {
		rl.Limit = n
	}
	if d, err := time.ParseDuration(f.Window); err != nil && errMsg == "" {
		errMsg = "Window must be a duration such as 30s, 1m or 1h."
	} else {
		rl.Window.Duration = d
	}
	var id string
	if errMsg == "" {
		var err error
		if id, err = s.addRateLimit(rl); err != nil {
			errMsg = "The rate limit was not added: " + err.Error() + "."
		}
	}
	if errMsg != "" {
		f.R = rl
		p := s.adminPage(r, sess, u, "rate-limits", "New rate limit", f)
		p.Error, p.Flash = errMsg, ""
		s.render(w, http.StatusBadRequest, "admin_rate_limit", p)
		return
	}
	s.log.InfoContext(r.Context(), "rate limit added", "id", id, "by", u.Username)
	redirectMsg(w, r, "/admin/rate-limits", "rate-limit-added")
}

func (s *Server) handleAdminRateLimitRemove(w http.ResponseWriter, r *http.Request, sess *Session, u *store.User) {
	s.removeRateLimit(r.PathValue("id"))
	redirectMsg(w, r, "/admin/rate-limits", "rate-limit-removed")
}

func (s *Server) handleAdminRateLimitsRemoveAll(w http.ResponseWriter, r *http.Request, sess *Session, u *store.User) {
	s.clearRateLimits()
	redirectMsg(w, r, "/admin/rate-limits", "rate-limits-removed")
}
