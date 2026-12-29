package server

import (
	"net/http"
	"slices"
	"strconv"
	"strings"

	"github.com/mortenskou/idpify/internal/config"
	"github.com/mortenskou/idpify/internal/store"
)

// The admin section for outages (outage.go): a list with an "End" button
// per outage and "End all", and a form to add one.

// outageRoleLabels describe the roles on the admin pages.
var outageRoleLabels = map[string]string{
	"discovery": "Discovery", "jwks": "Key set (JWKS)", "token": "Token", "userinfo": "Userinfo",
	"introspect": "Introspection", "revoke": "Revocation", "par": "Pushed authorization requests",
	"device_authorization": "Device authorization", "saml_metadata": "SAML metadata",
}

var outageModeLabels = map[string]string{
	config.OutageDelay: "Slow answer", config.OutageStatus: "Error status", config.OutageDrop: "Connection dropped",
	config.OutageHang: "No answer", config.OutageGarbage: "Cut-off answer",
}

// outageForm is what the outage pages show: the outages in effect, the
// choices, and the values of a form that was refused.
type outageForm struct {
	Outages  []activeOutage
	Roles    []option
	Modes    []option
	Statuses []int
	Clients  []option
	O        config.Outage
	// The numbers as typed, so a refused form shows them again.
	DelayMS, RetryAfter, Count string
}

func (s *Server) newOutageForm(o config.Outage) *outageForm {
	f := &outageForm{Outages: s.listOutages(), Statuses: config.OutageStatuses, O: o}
	for _, r := range config.OutageRoles {
		f.Roles = append(f.Roles, option{Value: r, Label: outageRoleLabels[r]})
	}
	for _, m := range config.OutageModes {
		f.Modes = append(f.Modes, option{Value: m, Label: outageModeLabels[m]})
	}
	for _, c := range s.store.Clients() {
		f.Clients = append(f.Clients, option{Value: c.ID, Label: displayName(c.Name, c.ID)})
	}
	return f
}

// RoleOn reports whether the form has role checked.
func (f *outageForm) RoleOn(role string) bool { return slices.Contains(f.O.Endpoints, role) }

func (s *Server) handleAdminOutages(w http.ResponseWriter, r *http.Request, sess *Session, u *store.User) {
	s.render(w, 200, "admin_outages", s.adminPage(r, sess, u, "outages", "Outages", s.newOutageForm(config.Outage{})))
}

func (s *Server) handleAdminOutageForm(w http.ResponseWriter, r *http.Request, sess *Session, u *store.User) {
	f := s.newOutageForm(config.Outage{Mode: config.OutageStatus, Status: http.StatusServiceUnavailable})
	s.render(w, 200, "admin_outage", s.adminPage(r, sess, u, "outages", "New outage", f))
}

func (s *Server) handleAdminOutageAdd(w http.ResponseWriter, r *http.Request, sess *Session, u *store.User) {
	form := r.PostForm
	o := config.Outage{Endpoints: form["endpoints"], Mode: form.Get("mode"), ClientID: form.Get("client_id")}
	f := s.newOutageForm(o)
	f.DelayMS, f.RetryAfter, f.Count = strings.TrimSpace(form.Get("delay_ms")), strings.TrimSpace(form.Get("retry_after")), strings.TrimSpace(form.Get("count"))
	// Only the mode's own settings are read: the form shows every field
	// without JavaScript, and the others are left as typed.
	errMsg := ""
	number := func(name, v string) *int {
		if v == "" || errMsg != "" {
			return nil
		}
		n, err := strconv.Atoi(v)
		if err != nil {
			errMsg = name + " must be a whole number."
			return nil
		}
		return &n
	}
	switch o.Mode {
	case config.OutageDelay:
		if n := number("delay_ms", f.DelayMS); n != nil {
			o.DelayMS = *n
		}
	case config.OutageStatus:
		o.Status, _ = strconv.Atoi(form.Get("status"))
		o.RetryAfter = number("retry_after", f.RetryAfter)
	}
	o.Count = number("count", f.Count)
	var id string
	if errMsg == "" {
		var err error
		if id, err = s.addOutage(o); err != nil {
			errMsg = "The outage was not added: " + err.Error() + "."
		}
	}
	if errMsg != "" {
		f.O = o
		p := s.adminPage(r, sess, u, "outages", "New outage", f)
		p.Error, p.Flash = errMsg, ""
		s.render(w, http.StatusBadRequest, "admin_outage", p)
		return
	}
	s.log.InfoContext(r.Context(), "outage added", "id", id, "by", u.Username)
	redirectMsg(w, r, "/admin/outages", "outage-added")
}

func (s *Server) handleAdminOutageEnd(w http.ResponseWriter, r *http.Request, sess *Session, u *store.User) {
	// An outage that already ended (its count used up) is not an error.
	s.removeOutage(r.PathValue("id"))
	redirectMsg(w, r, "/admin/outages", "outage-ended")
}

func (s *Server) handleAdminOutagesEndAll(w http.ResponseWriter, r *http.Request, sess *Session, u *store.User) {
	s.clearOutages()
	redirectMsg(w, r, "/admin/outages", "outages-ended")
}
