package server

import (
	"bytes"
	"errors"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"

	"github.com/mortenskou/idpify/internal/store"
)

// The admin pages for bulk users (bulk.go): import a CSV or JSON file, and
// generate users from a pattern. Both are linked from the Users page.

// generateForm is the generate page's values as typed.
type generateForm struct {
	Count, Start, Username, Password, Email, Name, Groups string
	Max                                                   int
}

func (s *Server) handleAdminUsersImportForm(w http.ResponseWriter, r *http.Request, sess *Session, u *store.User) {
	s.render(w, 200, "admin_users_import", s.adminPage(r, sess, u, "users", "Import users", map[string]any{"Max": maxBulkUsers}))
}

func (s *Server) handleAdminUsersImport(w http.ResponseWriter, r *http.Request, sess *Session, u *store.User) {
	res, err := s.adminImport(r)
	if err != nil {
		p := s.adminPage(r, sess, u, "users", "Import users", map[string]any{"Max": maxBulkUsers})
		s.bulkPageError(w, r, p, "admin_users_import", err)
		return
	}
	s.log.InfoContext(r.Context(), "users imported", "count", res.Created, "by", u.Username)
	s.redirectBulk(w, r, res)
}

// adminImport reads the uploaded file (JSON when its first non-blank
// character is [ or {, else CSV) and creates its users.
func (s *Server) adminImport(r *http.Request) (*bulkResult, error) {
	file, _, err := r.FormFile("file")
	if err != nil {
		return nil, badRequest{errors.New("choose a CSV or JSON file to import")}
	}
	defer file.Close()
	b, err := io.ReadAll(io.LimitReader(file, maxImportSize+1))
	if err != nil {
		return nil, badRequest{err}
	}
	if len(b) > maxImportSize {
		return nil, badRequest{errImportTooLarge}
	}
	t := bytes.TrimLeft(bytes.TrimPrefix(b, []byte("\ufeff")), " \t\r\n")
	seeds, err := parseImport(b, len(t) == 0 || (t[0] != '[' && t[0] != '{'))
	if err != nil {
		return nil, badRequest{err}
	}
	return s.bulkCreate(r.Context(), seeds)
}

func (s *Server) handleAdminUsersGenerateForm(w http.ResponseWriter, r *http.Request, sess *Session, u *store.User) {
	f := &generateForm{Count: "10", Username: "user{n}", Max: maxBulkUsers}
	s.render(w, 200, "admin_users_generate", s.adminPage(r, sess, u, "users", "Generate users", f))
}

func (s *Server) handleAdminUsersGenerate(w http.ResponseWriter, r *http.Request, sess *Session, u *store.User) {
	form := r.PostForm
	f := &generateForm{Count: strings.TrimSpace(form.Get("count")), Start: strings.TrimSpace(form.Get("start")),
		Username: strings.TrimSpace(form.Get("username")), Password: form.Get("password"), Email: strings.TrimSpace(form.Get("email")),
		Name: strings.TrimSpace(form.Get("name")), Groups: form.Get("groups"), Max: maxBulkUsers}
	res, err := s.adminGenerate(r, f)
	if err != nil {
		s.bulkPageError(w, r, s.adminPage(r, sess, u, "users", "Generate users", f), "admin_users_generate", err)
		return
	}
	s.log.InfoContext(r.Context(), "users generated", "count", res.Created, "by", u.Username)
	s.redirectBulk(w, r, res)
}

func (s *Server) adminGenerate(r *http.Request, f *generateForm) (*bulkResult, error) {
	g := generateRequest{Username: f.Username, Password: f.Password, Email: f.Email, Name: f.Name}
	n, err := strconv.Atoi(f.Count)
	if err != nil {
		return nil, badRequest{errors.New("count must be a whole number")}
	}
	g.Count = n
	if f.Start != "" {
		start, err := strconv.Atoi(f.Start)
		if err != nil {
			return nil, badRequest{errors.New("start must be a whole number")}
		}
		g.Start = &start
	}
	for grp := range strings.SplitSeq(f.Groups, ",") {
		if grp = strings.TrimSpace(grp); grp != "" {
			g.Groups = append(g.Groups, grp)
		}
	}
	seeds, err := g.seeds()
	if err != nil {
		return nil, badRequest{err}
	}
	return s.bulkCreate(r.Context(), seeds)
}

// bulkPageError shows the page again with what went wrong.
func (s *Server) bulkPageError(w http.ResponseWriter, r *http.Request, p page, tmpl string, err error) {
	st := bulkStatus(err)
	p.Error, p.Flash = "No user was created: "+err.Error()+".", ""
	if st == http.StatusInternalServerError {
		s.log.ErrorContext(r.Context(), "bulk user creation failed", "err", err)
		p.Error = "No user was created. The log has the reason."
	}
	s.render(w, st, tmpl, p)
}

// redirectBulk goes to the Users page with how many were created, or with
// the provisioning warning when a target failed or held a change back.
func (s *Server) redirectBulk(w http.ResponseWriter, r *http.Request, res *bulkResult) {
	if len(failedTargets(res.Provisioning)) > 0 || len(heldTargets(res.Provisioning)) > 0 {
		s.redirectProvisioned(w, r, "/admin/users", "", res.Provisioning)
		return
	}
	http.Redirect(w, r, "/admin/users?"+url.Values{"msg": {"users-created"}, "n": {strconv.Itoa(res.Created)}}.Encode(), http.StatusSeeOther)
}

// createdMessage is the Users page's message after a bulk creation: the
// count from the query when it is a non-negative integer (nothing else
// from the query reaches the page).
func createdMessage(q url.Values) string {
	if q.Get("msg") != "users-created" {
		return ""
	}
	n, err := strconv.Atoi(q.Get("n"))
	if err != nil || n < 0 {
		return ""
	}
	return plural(n, "user") + " created."
}
