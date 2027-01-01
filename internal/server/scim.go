package server

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"net"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/mortenskou/idpify/internal/config"
	"github.com/mortenskou/idpify/internal/store"
)

// SCIM 2.0 provisioning (RFC 7643, RFC 7644): IdPify is the client. For
// every enabled target it pushes users (and, when asked, groups) to the
// app's SCIM server, the way Entra ID's provisioning service does, but at
// once: every change an administrator or the test API makes is sent
// before the response. What each target holds is recorded in the store
// (app-side IDs and the values last sent), so only differences are sent.
// Seeding at start, /test/reset and deleting a target send nothing.

const (
	// defaultSCIMTimeout bounds each request to an app's SCIM server.
	defaultSCIMTimeout = 5 * time.Second
	// scimMaxBody is how much of an answer is read; scimExcerpt how much
	// of it the log keeps.
	scimMaxBody = 64 << 10
	scimExcerpt = 1 << 10
	// scimLogSize is how many requests the log keeps per target.
	scimLogSize     = 200
	scimContentType = "application/scim+json"

	scimUserURN    = "urn:ietf:params:scim:schemas:core:2.0:User"
	scimGroupURN   = "urn:ietf:params:scim:schemas:core:2.0:Group"
	scimEntURN     = "urn:ietf:params:scim:schemas:extension:enterprise:2.0:User"
	scimListURN    = "urn:ietf:params:scim:api:messages:2.0:ListResponse"
	scimPatchOpURN = "urn:ietf:params:scim:api:messages:2.0:PatchOp"

	// scimEmail is the PATCH path of the work email, scimEmailRemove the
	// path that removes it.
	scimEmail       = `emails[type eq "work"].value`
	scimEmailRemove = `emails[type eq "work"]`
	// scimWrongToken is appended to the token (or sent alone) by the
	// wrong_token fault.
	scimWrongToken = "idpify-wrong-token"
)

// Triggers, as the log names them.
const (
	trigUserCreated = "user created"
	trigUserUpdated = "user updated"
	trigUserDeleted = "user deleted"
	trigFullSync    = "full sync"
	trigRestart     = "restart"
	trigOnDemand    = "on demand"
	trigCycle       = "cycle"
	trigRetry       = "retry"
)

var (
	errTargetOff = errors.New("the target is switched off")
	errNoUser    = errors.New("no such user")
)

// ---- the log ----

// scimLogEntry is one request sent to a target. The token is never in it.
type scimLogEntry struct {
	Seq      int64     `json:"seq"`
	Time     time.Time `json:"time"`
	Trigger  string    `json:"trigger"`
	Method   string    `json:"method"`
	Path     string    `json:"path"` // relative to the base URL, with the query
	Request  string    `json:"request,omitempty"`
	Status   int       `json:"status"` // 0 when no answer came
	Response string    `json:"response,omitempty"`
	Error    string    `json:"error,omitempty"`
}

// DisplayPath is the path with its query decoded, for reading. The path
// itself stays escaped, so an app-side ID shows as it was sent.
func (e scimLogEntry) DisplayPath() string {
	path, query, ok := strings.Cut(e.Path, "?")
	if !ok {
		return e.Path
	}
	if q, err := url.QueryUnescape(query); err == nil {
		return path + "?" + q
	}
	return e.Path
}

// OK reports whether the request succeeded.
func (e scimLogEntry) OK() bool { return e.Error == "" }

// scimLog keeps the last scimLogSize requests per target, in memory only.
// Sequence numbers increase across the server.
type scimLog struct {
	mu  sync.Mutex
	seq int64
	m   map[string][]scimLogEntry // oldest first
}

func newSCIMLog() *scimLog { return &scimLog{m: map[string][]scimLogEntry{}} }

func (l *scimLog) add(target string, e scimLogEntry) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.seq++
	e.Seq = l.seq
	list := append(l.m[target], e)
	if len(list) > scimLogSize {
		list = slices.Clone(list[len(list)-scimLogSize:])
	}
	l.m[target] = list
}

// read returns the target's entries with a sequence number above after,
// newest first.
func (l *scimLog) read(target string, after int64) []scimLogEntry {
	l.mu.Lock()
	defer l.mu.Unlock()
	out := []scimLogEntry{}
	list := l.m[target]
	for i := len(list) - 1; i >= 0; i-- {
		if list[i].Seq > after {
			out = append(out, list[i])
		}
	}
	return out
}

// drop forgets one target's entries, clear every target's.
func (l *scimLog) drop(target string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	delete(l.m, target)
}

func (l *scimLog) clear() {
	l.mu.Lock()
	defer l.mu.Unlock()
	clear(l.m)
}

// ---- runs ----

// scimOutcome is how many requests to one target succeeded and failed.
type scimOutcome struct {
	Target    string `json:"target"`
	Succeeded int    `json:"succeeded"`
	Failed    int    `json:"failed"`
	// Held is set when the target is in quarantine and the change was
	// held back.
	Held bool `json:"held,omitempty"`
	// denied is set when the app answered a request with 401.
	denied bool
}

// scimRun is one trigger's work for one target, under the target's lock.
type scimRun struct {
	// ctx is the context of the request that started the run (for its
	// log lines and trace), context.Background() for background runs.
	ctx     context.Context
	s       *Server
	t       *store.ProvisioningTarget
	trigger string
	rec     *store.Provisioned
	out     scimOutcome
	// dead is set after a transport error or timeout: the rest of the run
	// sends nothing to the target, so an unreachable app costs one timeout.
	dead bool
}

// targetLock returns the mutex that serialises runs for one target.
func (s *Server) targetLock(id string) *sync.Mutex {
	m, _ := s.scimLocks.LoadOrStore(id, &sync.Mutex{})
	return m.(*sync.Mutex)
}

// runTarget runs fn for a target under its lock, with its records loaded.
func (s *Server) runTarget(ctx context.Context, t *store.ProvisioningTarget, trigger string, fn func(r *scimRun)) scimOutcome {
	mu := s.targetLock(t.ID)
	mu.Lock()
	defer mu.Unlock()
	r := &scimRun{ctx: ctx, s: s, t: t, trigger: trigger, rec: s.store.Provisioned(t.ID), out: scimOutcome{Target: t.ID}}
	fn(r)
	return r.out
}

// provisionUser tells every enabled target about a change of one user
// (created, changed or deleted), target by target in ID order.
func (s *Server) provisionUser(ctx context.Context, trigger, userID string) []scimOutcome {
	return s.provisionUsers(ctx, trigger, []string{userID})
}

// provisionUsers is provisionUser for several users at once (a bulk
// import): one run per target reconciles every user in turn and then each
// of their groups once, so a group gets its new members together and an
// unreachable app costs one timeout, not one per user.
func (s *Server) provisionUsers(ctx context.Context, trigger string, userIDs []string) []scimOutcome {
	var out []scimOutcome
	for _, t := range s.store.Targets() {
		if t.Disabled {
			continue
		}
		if s.inQuarantine(t.ID) {
			// The next successful retry or sync catches up.
			out = append(out, scimOutcome{Target: t.ID, Held: true})
			continue
		}
		out = append(out, s.runTarget(ctx, t, trigger, func(r *scimRun) { r.reconcileUsersAndGroups(userIDs) }))
	}
	return out
}

// heldTargets returns the IDs of the targets that held a change back.
func heldTargets(out []scimOutcome) []string {
	var ids []string
	for _, o := range out {
		if o.Held {
			ids = append(ids, o.Target)
		}
	}
	return ids
}

// failedTargets returns the IDs of the targets with a failed request.
func failedTargets(out []scimOutcome) []string {
	var ids []string
	for _, o := range out {
		if o.Failed > 0 {
			ids = append(ids, o.Target)
		}
	}
	return ids
}

// enabledTarget returns a target that may be provisioned to.
func (s *Server) enabledTarget(id string) (*store.ProvisioningTarget, error) {
	t, err := s.store.Target(id)
	if err != nil {
		return nil, err
	}
	if t.Disabled {
		return nil, errTargetOff
	}
	return t, nil
}

// provisionOnDemand reconciles one user and that user's groups.
func (s *Server) provisionOnDemand(ctx context.Context, target, username string) (scimOutcome, error) {
	t, err := s.enabledTarget(target)
	if err != nil {
		return scimOutcome{}, err
	}
	u, err := s.store.UserByUsername(username)
	if err != nil {
		return scimOutcome{}, errNoUser
	}
	return s.runTarget(ctx, t, trigOnDemand, func(r *scimRun) { r.reconcileUsersAndGroups([]string{u.ID}) }), nil
}

// deprovisionOnDemand deprovisions one user at the app as the target's
// deprovision setting says, leaving the user as it is in IdPify.
func (s *Server) deprovisionOnDemand(ctx context.Context, target, username string) (scimOutcome, error) {
	t, err := s.enabledTarget(target)
	if err != nil {
		return scimOutcome{}, err
	}
	u, err := s.store.UserByUsername(username)
	if err != nil {
		return scimOutcome{}, errNoUser
	}
	return s.runTarget(ctx, t, trigOnDemand, func(r *scimRun) {
		if rec := r.rec.Users[u.ID]; rec != nil {
			r.deprovisionUser(u.ID, rec, false)
		}
		users := s.store.Users()
		for _, g := range u.Groups {
			r.reconcileGroup(g, users)
		}
	}), nil
}

// syncTarget is "Provision now" (a full sync) or, with restart, "Restart
// provisioning", which forgets the records first, so every user is looked
// up again.
func (s *Server) syncTarget(ctx context.Context, target string, restart bool) (scimOutcome, error) {
	t, err := s.enabledTarget(target)
	if err != nil {
		return scimOutcome{}, err
	}
	trigger := trigFullSync
	if restart {
		// As Entra's restart, it takes the target out of quarantine; the
		// sync is then judged like any other.
		trigger = trigRestart
		s.endQuarantine(t.ID)
	}
	return s.fullSync(ctx, t, trigger, restart), nil
}

// fullSync reconciles every user and group of the target: the users by
// username, then recorded users no longer in IdPify, then every group in
// use or recorded. Restart forgets the records first.
func (r *scimRun) fullSync(restart bool) {
	if restart {
		if err := r.s.store.ForgetProvisioned(r.t.ID); err != nil {
			r.s.log.ErrorContext(r.ctx, "SCIM provisioning: forgetting the records failed", "target", r.t.ID, "err", err)
			r.out.Failed++
			return
		}
		r.rec = r.s.store.Provisioned(r.t.ID)
	}
	users := r.s.store.Users()
	groups := map[string]bool{}
	known := map[string]bool{}
	for _, u := range users {
		known[u.ID] = true
		for _, g := range u.Groups {
			groups[g] = true
		}
		r.reconcileUser(u.ID)
	}
	for _, id := range slices.Sorted(maps.Keys(r.rec.Users)) {
		if !known[id] {
			r.reconcileUser(id)
		}
	}
	for name := range r.rec.Groups {
		groups[name] = true
	}
	for _, name := range slices.Sorted(maps.Keys(groups)) {
		r.reconcileGroup(name, users)
	}
}

// deleteTarget deletes a target and its records, and forgets its log. The
// app is not told.
func (s *Server) deleteTarget(id string) error {
	mu := s.targetLock(id)
	mu.Lock()
	defer mu.Unlock()
	if err := s.store.DeleteTarget(id); err != nil {
		return err
	}
	s.scimLog.drop(id)
	return nil
}

// ---- requests ----

// send makes one request to the target, logs it and counts it. accept
// decides whether the answer is a success (nil: any 2xx); a transport
// error is always a failure and stops the run's further requests.
func (r *scimRun) send(method, path string, q url.Values, body any, accept func(status int, body []byte) error) (int, []byte, bool) {
	e := scimLogEntry{Time: r.s.now().UTC(), Trigger: r.trigger, Method: method, Path: path}
	if len(q) > 0 {
		e.Path += "?" + q.Encode()
	}
	var payload []byte
	if body != nil {
		payload, _ = json.Marshal(body)
		e.Request = string(payload)
	}
	fail := func(msg string) (int, []byte, bool) {
		e.Error = msg
		r.out.Failed++
		r.s.scimLog.add(r.t.ID, e)
		r.s.log.WarnContext(r.ctx, "SCIM provisioning request failed", "target", r.t.ID, "method", method, "path", path, "status", e.Status, "err", msg)
		return e.Status, nil, false
	}
	if r.dead {
		return fail("not sent: the app did not answer an earlier request of this run")
	}
	req, err := outboundRequest(r.ctx, method, r.t.BaseURL+e.Path, bytes.NewReader(payload))
	if err != nil {
		return fail(err.Error())
	}
	req.Header.Set("Accept", scimContentType)
	if body != nil {
		req.Header.Set("Content-Type", scimContentType)
	}
	switch tok := r.t.Token; r.t.Fault {
	case config.SCIMNoToken:
	case config.SCIMWrongToken:
		req.Header.Set("Authorization", "Bearer "+tok+scimWrongToken)
	default:
		if tok != "" {
			req.Header.Set("Authorization", "Bearer "+tok)
		}
	}
	client := &http.Client{
		Timeout:       time.Duration(r.s.scimTimeout.Load()),
		Transport:     traceTransport{r.s.bclTransport},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	res, err := client.Do(req)
	if err != nil {
		r.dead = true
		return fail(scimTransportError(err, client.Timeout))
	}
	data, err := io.ReadAll(io.LimitReader(res.Body, scimMaxBody))
	res.Body.Close()
	e.Status = res.StatusCode
	e.Response = excerpt(data)
	r.s.event(r.ctx, evProvisioning, "", r.t.ID, map[string]any{"method": method, "path": e.Path, "status": res.StatusCode})
	if res.StatusCode == http.StatusUnauthorized {
		r.out.denied = true
	}
	if err != nil {
		return fail("reading the answer: " + err.Error())
	}
	if accept == nil {
		accept = accept2xx
	}
	if err := accept(res.StatusCode, data); err != nil {
		return fail(err.Error())
	}
	r.out.Succeeded++
	r.s.scimLog.add(r.t.ID, e)
	return res.StatusCode, data, true
}

func accept2xx(status int, _ []byte) error {
	if status < 200 || status > 299 {
		return fmt.Errorf("the app answered %d", status)
	}
	return nil
}

// acceptCreated accepts a 2xx answer that holds the new resource's id.
func acceptCreated(status int, body []byte) error {
	if err := accept2xx(status, body); err != nil {
		return err
	}
	if resourceID(body) == "" {
		return errors.New("the answer had no id")
	}
	return nil
}

func resourceID(body []byte) string {
	var v struct {
		ID any `json:"id"`
	}
	if json.Unmarshal(body, &v) != nil {
		return ""
	}
	if s, ok := v.ID.(string); ok {
		return s
	}
	return ""
}

func excerpt(b []byte) string {
	if len(b) > scimExcerpt {
		b = b[:scimExcerpt]
	}
	return strings.ToValidUTF8(string(b), "�")
}

// filterString quotes a value for a SCIM filter.
func filterString(v string) string {
	return `"` + strings.NewReplacer(`\`, `\\`, `"`, `\"`).Replace(v) + `"`
}

// lookup finds a resource by one attribute: its id and whether one was
// found; ok is false when the request failed or the answer was not a list
// response.
func (r *scimRun) lookup(endpoint, attr, value string, extra url.Values) (id string, found, ok bool) {
	q := url.Values{"filter": {attr + " eq " + filterString(value)}}
	for k, v := range extra {
		q[k] = v
	}
	_, _, ok = r.send(http.MethodGet, endpoint, q, nil, func(status int, body []byte) error {
		if err := accept2xx(status, body); err != nil {
			return err
		}
		var list struct {
			Schemas      []string `json:"schemas"`
			TotalResults *int     `json:"totalResults"`
			Resources    []json.RawMessage
		}
		if json.Unmarshal(body, &list) != nil || !slices.Contains(list.Schemas, scimListURN) || list.TotalResults == nil {
			return errors.New("the answer is not a SCIM list response")
		}
		if len(list.Resources) > 0 {
			if id = resourceID(list.Resources[0]); id == "" {
				return errors.New("a resource in the answer has no id")
			}
			found = true
		}
		return nil
	})
	if !ok {
		return "", false, false
	}
	return id, found, true
}

func userPath(id string) string  { return "/Users/" + url.PathEscape(id) }
func groupPath(id string) string { return "/Groups/" + url.PathEscape(id) }

// ---- users ----

// scimPaths are the mapped attribute paths, in the order operations are
// sent.
var scimPaths = []string{"userName", "active", "displayName", "name.formatted", "name.givenName", "name.familyName", "title", scimEmail, "externalId",
	scimEntURN + ":employeeNumber", scimEntURN + ":department", scimEntURN + ":costCenter", scimEntURN + ":organization", scimEntURN + ":division", scimManager}

// scimManager is the enterprise extension's manager: a reference to the
// manager's resource in the app, by its app-side ID.
const scimManager = scimEntURN + ":manager"

// scimEnterprise are the enterprise extension's attributes taken from
// claims of the same name.
var scimEnterprise = []string{"employeeNumber", "department", "costCenter", "organization", "division"}

// scimValues maps a user to SCIM attribute paths, as Entra's default
// mapping does, for target t; empty values, and claims that are not
// strings, are left out. manager is the app-side ID of the user's manager
// ("" for none).
func (s *Server) scimValues(u *store.User, t *store.ProvisioningTarget, manager string) map[string]any {
	m := map[string]any{"userName": u.Username, "active": !u.Disabled, "externalId": s.scimExternalID(u, t)}
	set := func(path, v string) {
		if v != "" {
			m[path] = v
		}
	}
	claim := func(name string) string {
		v, _ := u.Claims[name].(string)
		return v
	}
	set("displayName", u.Name)
	set("name.formatted", u.Name)
	set("name.givenName", claim("given_name"))
	set("name.familyName", claim("family_name"))
	set("title", claim("job_title"))
	set(scimEmail, u.Email)
	for _, a := range scimEnterprise {
		set(scimEntURN+":"+a, claim(a))
	}
	set(scimManager, manager)
	return m
}

// scimExternalID is the user's externalId as the target says: the mail
// nickname (the mail_nickname claim, else the username up to its "@"), as
// Entra's default mapping sends, or the user ID (Entra's object ID under
// the Entra profile).
func (s *Server) scimExternalID(u *store.User, t *store.ProvisioningTarget) string {
	if t.ExternalID == config.ExternalIDObjectID {
		return s.profileExternalID(u)
	}
	if v, _ := u.Claims["mail_nickname"].(string); v != "" {
		return v
	}
	nick, _, _ := strings.Cut(u.Username, "@")
	return nick
}

// values maps a user for this run's target, with the app-side ID of the
// manager the user's manager claim names, when the app has that user.
func (r *scimRun) values(u *store.User) map[string]any {
	return r.s.scimValues(u, r.t, r.managerID(u))
}

// managerID is the app-side ID of the user the manager claim names (a
// username), or "" when it names nobody, the user themself, or a user the
// target has no record of.
func (r *scimRun) managerID(u *store.User) string {
	name, _ := u.Claims["manager"].(string)
	if name == "" {
		return ""
	}
	m, err := r.s.store.UserByUsername(name)
	if err != nil || m.ID == u.ID {
		return ""
	}
	if rec := r.rec.Users[m.ID]; rec != nil {
		return rec.ID
	}
	return ""
}

// scimUserResource is the user resource to create, from the mapped values.
func scimUserResource(vals map[string]any) map[string]any {
	res := map[string]any{"schemas": []string{scimUserURN, scimEntURN}}
	name, ent := map[string]any{}, map[string]any{}
	for path, v := range vals {
		switch {
		case path == scimManager:
			ent["manager"] = map[string]any{"value": v}
		case strings.HasPrefix(path, scimEntURN+":"):
			ent[strings.TrimPrefix(path, scimEntURN+":")] = v
		case path == scimEmail:
			res["emails"] = []map[string]any{{"value": v, "type": "work", "primary": true}}
		case strings.HasPrefix(path, "name."):
			name[strings.TrimPrefix(path, "name.")] = v
		default:
			res[path] = v
		}
	}
	if len(name) > 0 {
		res["name"] = name
	}
	if len(ent) > 0 {
		res[scimEntURN] = ent
	}
	return res
}

// inScope reports whether a user is provisioned to the target.
func (r *scimRun) inScope(u *store.User) bool {
	if len(r.t.ScopeGroups) == 0 {
		return true
	}
	for _, g := range u.Groups {
		if slices.Contains(r.t.ScopeGroups, g) {
			return true
		}
	}
	return false
}

// setUserRecord records (nil: forgets) what the target holds for a user.
func (r *scimRun) setUserRecord(userID string, rec *store.ProvisionedUser) {
	if rec == nil {
		delete(r.rec.Users, userID)
	} else {
		r.rec.Users[userID] = rec
	}
	if err := r.s.store.SetProvisionedUser(r.t.ID, userID, rec); err != nil {
		r.s.log.ErrorContext(r.ctx, "SCIM provisioning: recording the app-side ID failed", "target", r.t.ID, "user", userID, "err", err)
	}
}

// reconcileUsersAndGroups reconciles the users in turn, then once each
// group one of them has or is recorded in.
func (r *scimRun) reconcileUsersAndGroups(userIDs []string) {
	groups := map[string]bool{}
	for _, userID := range userIDs {
		if u, err := r.s.store.User(userID); err == nil {
			for _, g := range u.Groups {
				groups[g] = true
			}
		}
		for name, g := range r.rec.Groups {
			if _, ok := g.Members[userID]; ok {
				groups[name] = true
			}
		}
	}
	for _, userID := range userIDs {
		r.reconcileUser(userID)
	}
	if len(groups) == 0 || !r.t.ProvisionGroups {
		return
	}
	users := r.s.store.Users()
	for _, name := range slices.Sorted(maps.Keys(groups)) {
		r.reconcileGroup(name, users)
	}
}

// reconcileUser brings the app's copy of one user in line with IdPify:
// create (or adopt) an in-scope user it has no record of, send what
// differs for a recorded one, and deprovision one that was deleted or left
// the scope. A disabled user without a record is never created.
func (r *scimRun) reconcileUser(userID string) {
	before := r.rec.Users[userID]
	r.reconcileUserOnly(userID)
	after := r.rec.Users[userID]
	if (before == nil) != (after == nil) || (before != nil && before.ID != after.ID) {
		r.updateReports(userID, before)
	}
}

// updateReports sends the manager reference again to the provisioned
// users whose manager claim names this user, after the user's record at
// the app appeared, changed or went away. before is the user's record
// before the change, which names a deleted user.
func (r *scimRun) updateReports(userID string, before *store.ProvisionedUser) {
	name := ""
	if u, err := r.s.store.User(userID); err == nil {
		name = u.Username
	} else if before != nil {
		name, _ = before.Sent["userName"].(string)
	}
	if name == "" {
		return
	}
	reports := r.s.store.MatchUsers(func(v *store.User) bool {
		m, _ := v.Claims["manager"].(string)
		return m == name && v.ID != userID
	})
	for _, v := range reports {
		if rec := r.rec.Users[v.ID]; rec != nil && r.inScope(v) {
			r.updateUser(v, rec)
		}
	}
}

// reconcileUserOnly is reconcileUser without the update of the user's
// reports.
func (r *scimRun) reconcileUserOnly(userID string) {
	u, err := r.s.store.User(userID)
	gone := err != nil
	rec := r.rec.Users[userID]
	switch {
	case gone || !r.inScope(u):
		if rec != nil {
			r.deprovisionUser(userID, rec, gone)
		}
	case rec == nil:
		if !u.Disabled {
			r.createUser(u)
		}
	default:
		r.updateUser(u, rec)
	}
}

// updateUser sends one PATCH with the attributes that differ from what was
// last sent. A 404 means the app lost the user: the record is forgotten and
// the user provisioned again.
func (r *scimRun) updateUser(u *store.User, rec *store.ProvisionedUser) {
	want := r.values(u)
	ops := diffOps(rec.Sent, want)
	if len(ops) == 0 {
		return
	}
	status, _, ok := r.send(http.MethodPatch, userPath(rec.ID), nil, r.patchBody(ops), nil)
	switch {
	case ok:
		r.setUserRecord(u.ID, &store.ProvisionedUser{ID: rec.ID, Sent: want})
	case status == http.StatusNotFound:
		r.setUserRecord(u.ID, nil)
		if !u.Disabled {
			r.createUser(u)
		}
	}
}

// diffOps are the operations that turn sent into want: replace for a
// value that is new or changed, remove for one that became empty.
func diffOps(sent, want map[string]any) []scimOp {
	var ops []scimOp
	for _, p := range scimPaths {
		w, has := want[p]
		old, had := sent[p]
		switch {
		case has && (!had || !sameValue(old, w)):
			ops = append(ops, scimOp{op: "replace", path: p, value: w, added: !had})
		case had && !has:
			rp := p
			if p == scimEmail {
				rp = scimEmailRemove
			}
			ops = append(ops, scimOp{op: "remove", path: rp})
		}
	}
	return ops
}

func sameValue(a, b any) bool { return fmt.Sprint(a) == fmt.Sprint(b) }

// deprovisionUser deprovisions a recorded user as the target says:
// "delete" sends DELETE (404 counts as done) and forgets the record;
// "disable" sends active false unless that was sent already. A user that
// is gone from IdPify is forgotten once the app was told.
func (r *scimRun) deprovisionUser(userID string, rec *store.ProvisionedUser, gone bool) {
	if r.t.Deprovision == config.DeprovisionDelete {
		_, _, ok := r.send(http.MethodDelete, userPath(rec.ID), nil, nil, func(status int, body []byte) error {
			if status == http.StatusNotFound {
				return nil
			}
			return accept2xx(status, body)
		})
		if ok {
			r.setUserRecord(userID, nil)
		}
		return
	}
	if active, _ := rec.Sent["active"].(bool); active || rec.Sent["active"] == nil {
		status, _, ok := r.send(http.MethodPatch, userPath(rec.ID), nil, r.patchBody([]scimOp{{op: "replace", path: "active", value: false}}), nil)
		switch {
		case status == http.StatusNotFound:
			r.setUserRecord(userID, nil)
			return
		case !ok:
			return
		}
		sent := maps.Clone(rec.Sent)
		if sent == nil {
			sent = map[string]any{}
		}
		sent["active"] = false
		rec = &store.ProvisionedUser{ID: rec.ID, Sent: sent}
		r.setUserRecord(userID, rec)
	}
	if gone {
		r.setUserRecord(userID, nil)
	}
}

// createUser provisions a user the target has no record of: a lookup by
// userName, then a POST, or adoption of the user the app already has.
func (r *scimRun) createUser(u *store.User) {
	want := r.values(u)
	id, found, ok := r.lookup("/Users", "userName", u.Username, nil)
	if !ok {
		return
	}
	if found {
		r.adoptUser(u.ID, id, want)
		return
	}
	status, body, ok := r.send(http.MethodPost, "/Users", nil, scimUserResource(want), acceptCreated)
	switch {
	case ok:
		r.setUserRecord(u.ID, &store.ProvisionedUser{ID: resourceID(body), Sent: want})
	case status == http.StatusConflict:
		if id, found, ok := r.lookup("/Users", "userName", u.Username, nil); ok && found {
			r.adoptUser(u.ID, id, want)
		}
	}
}

// adoptUser takes over a user the app already has: its ID is recorded once
// a PATCH replacing every mapped attribute succeeded.
func (r *scimRun) adoptUser(userID, id string, want map[string]any) {
	var ops []scimOp
	for _, p := range scimPaths {
		if v, ok := want[p]; ok {
			ops = append(ops, scimOp{op: "replace", path: p, value: v})
		}
	}
	if _, _, ok := r.send(http.MethodPatch, userPath(id), nil, r.patchBody(ops), nil); ok {
		r.setUserRecord(userID, &store.ProvisionedUser{ID: id, Sent: want})
	}
}

// scimOp is one PATCH operation: op is "add", "replace" or "remove".
type scimOp struct {
	op, path string
	value    any
	// added says the attribute had no value before.
	added bool
}

// patchBody is a PatchOp request in the target's style: "standard" sends
// the operations as they are; "entra" capitalises them, says Add for an
// attribute that had no value and sends booleans as "True" and "False", as
// Entra does without its SCIM compliance flag.
func (r *scimRun) patchBody(ops []scimOp) map[string]any {
	entra := r.t.PatchStyle == config.PatchEntra
	out := []map[string]any{}
	for _, o := range ops {
		op, value := o.op, o.value
		if o.path == scimManager {
			out = append(out, r.managerOp(o, entra))
			continue
		}
		if entra {
			if op == "replace" && o.added {
				op = "add"
			}
			op = strings.ToUpper(op[:1]) + op[1:]
			if b, ok := value.(bool); ok {
				value = "False"
				if b {
					value = "True"
				}
			}
		}
		m := map[string]any{"op": op, "path": o.path}
		if value != nil {
			m["value"] = value
		}
		out = append(out, m)
	}
	return map[string]any{"schemas": []string{scimPatchOpURN}, "Operations": out}
}

// managerOp is the operation for the manager reference. Standard style
// replaces the enterprise path with {"value": id}; Entra's style says Add
// with the short path "manager" and a list holding $ref (the app's own
// Users URL for the ID) and value, as Entra does. A removal is "remove"
// ("Remove", path "manager", in Entra's style).
func (r *scimRun) managerOp(o scimOp, entra bool) map[string]any {
	switch {
	case o.op == "remove" && entra:
		return map[string]any{"op": "Remove", "path": "manager"}
	case o.op == "remove":
		return map[string]any{"op": "remove", "path": scimManager}
	case entra:
		id := fmt.Sprint(o.value)
		return map[string]any{"op": "Add", "path": "manager",
			"value": []map[string]any{{"$ref": strings.TrimSuffix(r.t.BaseURL, "/") + userPath(id), "value": id}}}
	}
	return map[string]any{"op": "replace", "path": scimManager, "value": map[string]any{"value": o.value}}
}

// ---- groups ----

// groupInScope reports whether a group is provisioned to the target.
func (r *scimRun) groupInScope(name string) bool {
	return r.t.ProvisionGroups && (len(r.t.ScopeGroups) == 0 || slices.Contains(r.t.ScopeGroups, name))
}

func (r *scimRun) setGroupRecord(name string, rec *store.ProvisionedGroup) {
	if rec == nil {
		delete(r.rec.Groups, name)
	} else {
		r.rec.Groups[name] = rec
	}
	if err := r.s.store.SetProvisionedGroup(r.t.ID, name, rec); err != nil {
		r.s.log.ErrorContext(r.ctx, "SCIM provisioning: recording the group failed", "target", r.t.ID, "group", name, "err", err)
	}
}

// reconcileGroup brings one group's members in line with IdPify: the
// in-scope users that have the group and are provisioned. The group is
// created (or found) only when it has members to add, and deleted when it
// is gone: out of scope, or held by no IdPify user (as Entra deletes a
// group that is deleted or leaves the scope).
func (r *scimRun) reconcileGroup(name string, users []*store.User) {
	if !r.t.ProvisionGroups {
		return
	}
	if g := r.rec.Groups[name]; g != nil && (!r.groupInScope(name) || !heldBy(name, users)) {
		r.deleteGroup(name, g)
		return
	}
	if !r.groupInScope(name) {
		return
	}
	r.reconcileGroupOnce(name, users, true)
}

// heldBy reports whether any of users has the group.
func heldBy(name string, users []*store.User) bool {
	return slices.ContainsFunc(users, func(u *store.User) bool { return slices.Contains(u.Groups, name) })
}

// deleteGroup deletes a gone group at the app and drops its record; a 404
// means the app has already lost it. A refused delete keeps the record,
// so a later sync tries again.
func (r *scimRun) deleteGroup(name string, g *store.ProvisionedGroup) {
	accept := func(status int, body []byte) error {
		if status == http.StatusNotFound {
			return nil
		}
		return accept2xx(status, body)
	}
	if _, _, ok := r.send(http.MethodDelete, groupPath(g.ID), nil, nil, accept); ok {
		r.setGroupRecord(name, nil)
	}
}

func (r *scimRun) reconcileGroupOnce(name string, users []*store.User, retry bool) {
	want := map[string]string{} // IdPify user ID to app-side ID
	for _, u := range users {
		if rec := r.rec.Users[u.ID]; rec != nil && slices.Contains(u.Groups, name) && r.inScope(u) {
			want[u.ID] = rec.ID
		}
	}
	g := r.rec.Groups[name]
	if g == nil {
		if len(want) == 0 {
			return
		}
		if g = r.createGroup(name); g == nil {
			return
		}
	}
	var add, remove []string
	for _, uid := range slices.Sorted(maps.Keys(want)) {
		if g.Members[uid] != want[uid] {
			add = append(add, want[uid])
		}
	}
	for _, uid := range slices.Sorted(maps.Keys(g.Members)) {
		if app := g.Members[uid]; want[uid] != app && !slices.Contains(add, app) {
			remove = append(remove, app)
		}
	}
	if len(add) == 0 && len(remove) == 0 {
		return
	}
	var ops []scimOp
	if len(add) > 0 {
		ops = append(ops, scimOp{op: "add", path: "members", value: memberValues(add)})
	}
	if len(remove) > 0 {
		if r.t.PatchStyle == config.PatchEntra {
			ops = append(ops, scimOp{op: "remove", path: "members", value: memberValues(remove)})
		} else {
			for _, id := range remove {
				ops = append(ops, scimOp{op: "remove", path: "members[value eq " + filterString(id) + "]"})
			}
		}
	}
	status, _, ok := r.send(http.MethodPatch, groupPath(g.ID), nil, r.patchBody(ops), nil)
	switch {
	case ok:
		r.setGroupRecord(name, &store.ProvisionedGroup{ID: g.ID, Members: want})
	case status == http.StatusNotFound && retry:
		// The app lost the group: find or create it again.
		r.setGroupRecord(name, nil)
		r.reconcileGroupOnce(name, users, false)
	}
}

func memberValues(ids []string) []map[string]string {
	out := make([]map[string]string, len(ids))
	for i, id := range ids {
		out[i] = map[string]string{"value": id}
	}
	return out
}

// createGroup finds the group by displayName or creates it without
// members, as Entra does, and records it.
func (r *scimRun) createGroup(name string) *store.ProvisionedGroup {
	find := func() (string, bool, bool) {
		return r.lookup("/Groups", "displayName", name, url.Values{"excludedAttributes": {"members"}})
	}
	id, found, ok := find()
	if !ok {
		return nil
	}
	if !found {
		status, body, ok := r.send(http.MethodPost, "/Groups", nil,
			map[string]any{"schemas": []string{scimGroupURN}, "displayName": name, "externalId": name}, acceptCreated)
		switch {
		case ok:
			id = resourceID(body)
		case status == http.StatusConflict:
			if id, found, ok = find(); !ok || !found {
				return nil
			}
		default:
			return nil
		}
	}
	g := &store.ProvisionedGroup{ID: id, Members: map[string]string{}}
	r.setGroupRecord(name, g)
	return g
}

// scimTransportError is the log text of a request that got no answer: a
// timeout in the same words whichever way Go's client reported it (as
// "Client.Timeout exceeded" or as a bare deadline), else the error, which
// names the URL and never the token.
func scimTransportError(err error, timeout time.Duration) string {
	var ne net.Error
	if errors.Is(err, context.DeadlineExceeded) || (errors.As(err, &ne) && ne.Timeout()) {
		return fmt.Sprintf("Timeout: no answer within %s", timeout)
	}
	return err.Error()
}
