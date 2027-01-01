package server

import (
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"

	"github.com/mortenskou/idpify/internal/config"
	"github.com/mortenskou/idpify/internal/store"
)

// The admin section for SCIM provisioning targets: list, form (the token
// is never shown), delete, full sync, restart, on-demand provisioning and
// deprovisioning, and the log.

var (
	deprovisionOptions = []option{
		{config.DeprovisionDisable, "Disable — set active to false (Entra's default)"},
		{config.DeprovisionDelete, "Delete — send DELETE"},
	}
	patchStyleOptions = []option{
		{config.PatchStandard, "Standard — RFC 7644, as Entra sends with its compliance fixes"},
		{config.PatchEntra, `Entra legacy — "Replace", "False", member removal by value list`},
	}
	externalIDOptions = []option{
		{config.ExternalIDMailNickname, "Mail nickname (Entra's default)"},
		{config.ExternalIDObjectID, "Object ID (the user ID; the oid under the Entra profile)"},
	}
	scimFaultOptions = []option{
		{"", "None — behave correctly"},
		{config.SCIMWrongToken, "Wrong bearer token"},
		{config.SCIMNoToken, "No Authorization header"},
	}
)

// provisioningMessages are the target page's results; %d are the
// requests that succeeded and failed.
var provisioningMessages = map[string]string{
	"synced":        "Provision now finished: %d requests succeeded, %d failed.",
	"restarted":     "Restart finished: %d requests succeeded, %d failed.",
	"provisioned":   "Provisioned on demand: %d requests succeeded, %d failed.",
	"deprovisioned": "Deprovisioned on demand: %d requests succeeded, %d failed.",
}

type targetForm struct {
	T                     *store.ProvisioningTarget
	IsNew                 bool
	Scope                 string
	HasToken              bool
	Deprovision, Styles   []option
	ExternalIDs           []option
	Faults                []option
	Log                   []scimLogEntry
	Username              string
	Recorded, RecordedGrp int
	Status                provisioningStatus
}

// targetRow is a target on the list, with whether it is in quarantine.
type targetRow struct {
	*store.ProvisioningTarget
	Quarantined bool
}

func (s *Server) newTargetForm(t *store.ProvisioningTarget, isNew bool) targetForm {
	f := targetForm{T: t, IsNew: isNew, Scope: strings.Join(t.ScopeGroups, ", "), HasToken: t.Token != "",
		Deprovision: deprovisionOptions, Styles: patchStyleOptions, ExternalIDs: externalIDOptions, Faults: scimFaultOptions}
	if !isNew {
		f.Log = s.scimLog.read(t.ID, 0)
		p := s.store.Provisioned(t.ID)
		f.Recorded, f.RecordedGrp = len(p.Users), len(p.Groups)
		f.Status = s.provisioningStatus(t)
	}
	return f
}

func (s *Server) handleAdminTargets(w http.ResponseWriter, r *http.Request, sess *Session, u *store.User) {
	var rows []targetRow
	for _, t := range s.store.Targets() {
		rows = append(rows, targetRow{t, s.provisioningStatus(t).Quarantine != nil})
	}
	s.render(w, 200, "admin_targets", s.adminPage(r, sess, u, "provisioning", "Provisioning", rows))
}

func (s *Server) handleAdminTargetForm(w http.ResponseWriter, r *http.Request, sess *Session, u *store.User) {
	f := s.newTargetForm(&store.ProvisioningTarget{Deprovision: config.DeprovisionDisable, PatchStyle: config.PatchStandard}, true)
	title := "New target"
	p := s.adminPage(r, sess, u, "provisioning", title, nil)
	if id := r.PathValue("id"); id != "" {
		t, err := s.store.Target(id)
		if err != nil {
			s.renderError(w, r, http.StatusNotFound, "Not found", "No such provisioning target.")
			return
		}
		f = s.newTargetForm(t, false)
		p.Title = displayName(t.Name, t.ID)
		q := r.URL.Query()
		if tmpl, ok := provisioningMessages[q.Get("msg")]; ok {
			okN, _ := strconv.Atoi(q.Get("ok"))
			failN, _ := strconv.Atoi(q.Get("fail"))
			if failN == 0 {
				p.Flash = fmt.Sprintf(tmpl, okN, failN)
			} else {
				p.Warning = fmt.Sprintf(tmpl, okN, failN) + " The log below says why."
			}
		}
		f.Username = q.Get("username")
	}
	p.D = f
	s.render(w, 200, "admin_target", p)
}

func (s *Server) handleAdminTargetSave(w http.ResponseWriter, r *http.Request, sess *Session, u *store.User) {
	id := r.PathValue("id")
	form := r.PostForm
	t := &store.ProvisioningTarget{
		ID: strings.TrimSpace(form.Get("id")), Name: strings.TrimSpace(form.Get("name")),
		Disabled: form.Get("enabled") != "on", BaseURL: strings.TrimSpace(form.Get("base_url")),
		ScopeGroups: splitList(form.Get("scope_groups")), ProvisionGroups: form.Get("provision_groups") == "on",
		Deprovision: form.Get("deprovision"), PatchStyle: form.Get("patch_style"), Fault: form.Get("fault"),
		ExternalID: form.Get("external_id"), CycleInterval: strings.TrimSpace(form.Get("cycle_interval")),
	}
	if id != "" {
		mu := s.targetLock(id)
		mu.Lock()
		defer mu.Unlock()
		old, err := s.store.Target(id)
		if err != nil {
			s.renderError(w, r, http.StatusNotFound, "Not found", "No such provisioning target.")
			return
		}
		t.ID, t.Token = old.ID, old.Token
	}
	switch tok := form.Get("token"); {
	case form.Get("remove_token") == "on":
		t.Token = ""
	case tok != "":
		t.Token = tok
	}
	errMsg := ""
	switch {
	case t.ID == "":
		errMsg = "ID is required. Use a short name such as the app's name."
	case !config.ValidSCIMBaseURL(t.BaseURL):
		errMsg = "Base URL must be an absolute http or https URL without user info, query or fragment, such as https://app.example/scim/v2."
	case !optionValue(deprovisionOptions, t.Deprovision):
		errMsg = "Deprovisioning must be one of the listed choices."
	case !optionValue(patchStyleOptions, t.PatchStyle):
		errMsg = "PATCH style must be one of the listed choices."
	case t.ExternalID != "" && !optionValue(externalIDOptions, t.ExternalID):
		errMsg = "External ID must be one of the listed choices."
	case !optionValue(scimFaultOptions, t.Fault):
		errMsg = "Fault injection must be one of the listed choices."
	case config.CheckCycleInterval(t.CycleInterval) != nil:
		errMsg = "Cycle interval (cycle_interval) must be a duration from 1m to 24h, such as 40m, or empty for no cycles."
	}
	t.BaseURL = strings.TrimRight(t.BaseURL, "/")
	if errMsg == "" {
		if err := s.store.PutTarget(t, id == ""); err != nil {
			errMsg = err.Error()
			if errors.Is(err, store.ErrExists) {
				errMsg = "A target with that ID already exists. Choose another ID."
			}
		} else {
			s.scheduleTarget(t)
		}
	}
	if errMsg != "" {
		f := s.newTargetForm(t, id == "")
		p := s.adminPage(r, sess, u, "provisioning", "Provisioning target", f)
		p.Error, p.Flash = errMsg, ""
		s.render(w, http.StatusBadRequest, "admin_target", p)
		return
	}
	msg := "saved"
	if id == "" {
		msg = "created"
	}
	redirectMsg(w, r, "/admin/provisioning/"+url.PathEscape(t.ID), msg)
}

func optionValue(opts []option, v string) bool {
	return slices.ContainsFunc(opts, func(o option) bool { return o.Value == v })
}

func (s *Server) handleAdminTargetDelete(w http.ResponseWriter, r *http.Request, sess *Session, u *store.User) {
	if err := s.deleteTarget(r.PathValue("id")); err != nil {
		s.storeError(w, r, err, "No such provisioning target.")
		return
	}
	redirectMsg(w, r, "/admin/provisioning", "deleted")
}

// handleAdminTargetRun runs a sync, a restart or an on-demand action and
// redirects to the target page with the counts.
func (s *Server) handleAdminTargetRun(msg string) func(http.ResponseWriter, *http.Request, *Session, *store.User) {
	return func(w http.ResponseWriter, r *http.Request, sess *Session, u *store.User) {
		id := r.PathValue("id")
		username := strings.TrimSpace(r.PostForm.Get("username"))
		var out scimOutcome
		var err error
		switch msg {
		case "synced":
			out, err = s.syncTarget(r.Context(), id, false)
		case "restarted":
			out, err = s.syncTarget(r.Context(), id, true)
		case "provisioned":
			out, err = s.provisionOnDemand(r.Context(), id, username)
		case "deprovisioned":
			out, err = s.deprovisionOnDemand(r.Context(), id, username)
		}
		page := "/admin/provisioning/" + url.PathEscape(id)
		switch {
		case errors.Is(err, store.ErrNotFound):
			s.renderError(w, r, http.StatusNotFound, "Not found", "No such provisioning target.")
		case errors.Is(err, errTargetOff):
			redirectMsg(w, r, page, "target-off")
		case errors.Is(err, errNoUser):
			http.Redirect(w, r, page+"?"+url.Values{"msg": {"no-user"}, "username": {username}}.Encode(), http.StatusSeeOther)
		case err != nil:
			s.storeError(w, r, err, "No such provisioning target.")
		default:
			http.Redirect(w, r, page+"?"+url.Values{"msg": {msg}, "ok": {strconv.Itoa(out.Succeeded)}, "fail": {strconv.Itoa(out.Failed)}}.Encode(), http.StatusSeeOther)
		}
	}
}

// provisioningLabel introduces the targets provisioningFailures lists.
func provisioningLabel(r *http.Request) string {
	if r.URL.Query().Get("msg") == "saved-provisioning-held" {
		return "Held back at"
	}
	return "Failed at"
}

// provisioningFailures returns the targets named in a user page's failed
// parameter that exist, so no text from the URL is shown.
func (s *Server) provisioningFailures(r *http.Request) []option {
	param := ""
	switch r.URL.Query().Get("msg") {
	case "saved-provisioning-failed":
		param = "failed"
	case "saved-provisioning-held":
		param = "held"
	default:
		return nil
	}
	var out []option
	for _, id := range strings.Split(r.URL.Query().Get(param), ",") {
		if t, err := s.store.Target(id); err == nil {
			out = append(out, option{t.ID, displayName(t.Name, t.ID)})
		}
	}
	return out
}
