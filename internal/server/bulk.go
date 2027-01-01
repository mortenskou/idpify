package server

import (
	"bytes"
	"context"
	"encoding/csv"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"

	"github.com/mortenskou/idpify/internal/config"
	"github.com/mortenskou/idpify/internal/store"
	"github.com/mortenskou/idpify/internal/totp"
)

// Bulk users: importing users from CSV or JSON and generating them from a
// pattern (openspec change bulk-users). Both make user seeds, checked as
// the configuration file's are, and create them all or none.

const (
	// maxBulkUsers is the most users one import or generation creates.
	maxBulkUsers = 10_000
	// maxImportSize is the largest import body or file.
	maxImportSize = 8 << 20
)

var errImportTooLarge = fmt.Errorf("an import is at most %d MiB", maxImportSize>>20)

// bulkSeeds is what an import or generation creates: the seeds and, per
// seed, where it came from (a CSV line, a JSON index), for errors.
type bulkSeeds struct {
	seeds  []config.UserSeed
	labels []string
}

func (b *bulkSeeds) add(us config.UserSeed, label string) {
	b.seeds = append(b.seeds, us)
	b.labels = append(b.labels, label)
}

// labelled names the row of the user an error names (config errors say
// `user "name"`), or returns err as it is.
func (b *bulkSeeds) labelled(err error) error {
	msg := err.Error()
	for i, us := range b.seeds {
		if strings.Contains(msg, fmt.Sprintf("user %q", us.Username)) {
			return fmt.Errorf("%s: %w", b.labels[i], err)
		}
	}
	return err
}

// parseUsersJSON reads a list of user seeds, or an object whose users is
// one (a configuration file or an export; its other members are ignored).
func parseUsersJSON(b []byte) (*bulkSeeds, error) {
	b = bytes.TrimSpace(b)
	var list []json.RawMessage
	switch {
	case len(b) > 0 && b[0] == '[':
		if err := json.Unmarshal(b, &list); err != nil {
			return nil, err
		}
	case len(b) > 0 && b[0] == '{':
		var obj struct {
			Users []json.RawMessage `json:"users"`
		}
		if err := json.Unmarshal(b, &obj); err != nil {
			return nil, err
		}
		list = obj.Users
	default:
		return nil, errors.New("the JSON must be a list of users, or an object with users")
	}
	out := &bulkSeeds{}
	for i, raw := range list {
		var us config.UserSeed
		dec := json.NewDecoder(bytes.NewReader(raw))
		dec.DisallowUnknownFields()
		if err := dec.Decode(&us); err != nil {
			return nil, fmt.Errorf("users[%d]: %w", i, err)
		}
		out.add(us, fmt.Sprintf("users[%d]", i))
	}
	return out, nil
}

// csvFields are the columns a CSV import knows, besides claim:<name>.
var csvFields = []string{"username", "password", "password_hash", "email", "name", "groups", "admin", "mfa", "disabled", "id", "totp_secret"}

// parseUsersCSV reads a CSV with a header row naming its columns.
func parseUsersCSV(b []byte) (*bulkSeeds, error) {
	r := csv.NewReader(bytes.NewReader(bytes.TrimPrefix(b, []byte("\ufeff"))))
	header, err := r.Read()
	if err != nil {
		return nil, fmt.Errorf("the header row: %w", err)
	}
	seen := map[string]bool{}
	for i, h := range header {
		h = strings.TrimSpace(h)
		header[i] = h
		if !slices.Contains(csvFields, h) && (!strings.HasPrefix(h, "claim:") || h == "claim:") {
			return nil, fmt.Errorf("unknown column %q: the columns are %s and claim:<name>", h, strings.Join(csvFields, ", "))
		}
		if seen[h] {
			return nil, fmt.Errorf("column %q appears twice", h)
		}
		seen[h] = true
	}
	if !seen["username"] {
		return nil, errors.New(`the header row has no "username" column`)
	}
	out := &bulkSeeds{}
	for {
		row, err := r.Read()
		if err == io.EOF {
			break
		}
		if err != nil {
			return nil, err // csv errors name the line
		}
		line, _ := r.FieldPos(0)
		label := fmt.Sprintf("line %d", line)
		var us config.UserSeed
		for i, v := range row {
			col := header[i]
			if v == "" {
				continue
			}
			switch col {
			case "username":
				us.Username = v
			case "password":
				us.Password = v
			case "password_hash":
				us.PasswordHash = v
			case "email":
				us.Email = v
			case "name":
				us.Name = v
			case "groups":
				for g := range strings.SplitSeq(v, ";") {
					if g = strings.TrimSpace(g); g != "" {
						us.Groups = append(us.Groups, g)
					}
				}
			case "admin", "disabled":
				on, err := strconv.ParseBool(v)
				if err != nil {
					return nil, fmt.Errorf("%s: %s %q must be true or false", label, col, v)
				}
				if col == "admin" {
					us.Admin = on
				} else {
					us.Disabled = on
				}
			case "mfa":
				us.MFA = v
			case "id":
				us.ID = v
			case "totp_secret":
				us.TOTPSecret = v
			default:
				if us.Claims == nil {
					us.Claims = map[string]any{}
				}
				us.Claims[strings.TrimPrefix(col, "claim:")] = v
			}
		}
		out.add(us, label)
	}
	return out, nil
}

// generateRequest is a generation: count users from patterns with {n}.
type generateRequest struct {
	Count    int            `json:"count"`
	Start    *int           `json:"start"`
	Username string         `json:"username"`
	Password string         `json:"password"`
	Email    string         `json:"email"`
	Name     string         `json:"name"`
	Groups   []string       `json:"groups"`
	Claims   map[string]any `json:"claims"`
	MFA      string         `json:"mfa"`
}

// seeds makes the generation's seeds: {n} is the number, zero-padded to
// the digits of the largest.
func (g generateRequest) seeds() (*bulkSeeds, error) {
	start := 1
	if g.Start != nil {
		start = *g.Start
	}
	switch {
	case !strings.Contains(g.Username, "{n}"):
		return nil, errors.New("username must contain {n}, the number")
	case g.Count < 1 || g.Count > maxBulkUsers:
		return nil, fmt.Errorf("count must be from 1 to %d", maxBulkUsers)
	case start < 0:
		return nil, errors.New("start must be 0 or more")
	}
	width := len(strconv.Itoa(start + g.Count - 1))
	out := &bulkSeeds{}
	for n := start; n < start+g.Count; n++ {
		num := fmt.Sprintf("%0*d", width, n)
		fill := func(s string) string { return strings.ReplaceAll(s, "{n}", num) }
		us := config.UserSeed{Username: fill(g.Username), Password: fill(g.Password), Email: fill(g.Email), Name: fill(g.Name),
			Groups: slices.Clone(g.Groups), MFA: g.MFA}
		if g.Claims != nil {
			us.Claims = make(map[string]any, len(g.Claims))
			for k, v := range g.Claims {
				if s, ok := v.(string); ok {
					v = fill(s)
				}
				us.Claims[k] = v
			}
		}
		out.add(us, us.Username)
	}
	return out, nil
}

// bulkResult is what a bulk creation did: the users, and per provisioning
// target the requests that succeeded and failed over all of them.
type bulkResult struct {
	Created      int           `json:"created"`
	Users        []bulkUser    `json:"users"`
	Provisioning []scimOutcome `json:"provisioning"`
}

type bulkUser struct {
	ID       string `json:"id"`
	Username string `json:"username"`
}

// bulkCreate checks the seeds as the configuration file's, creates them all
// or none, and provisions each. A refusal is a badRequest, or wraps
// store.ErrExists for a username or ID already stored.
func (s *Server) bulkCreate(ctx context.Context, b *bulkSeeds) (*bulkResult, error) {
	switch {
	case len(b.seeds) == 0:
		return nil, badRequest{errors.New("there are no users to import")}
	case len(b.seeds) > maxBulkUsers:
		return nil, badRequest{fmt.Errorf("%d users: at most %d at once", len(b.seeds), maxBulkUsers)}
	}
	checked, err := config.CheckUserSeeds(s.cfg, b.seeds)
	if err != nil {
		return nil, badRequest{b.labelled(err)}
	}
	// Hashing is the slow part: in parallel, as many as there are CPUs.
	users := make([]*store.User, len(checked))
	errs := make([]error, len(checked))
	now := s.now()
	var wg sync.WaitGroup
	next := make(chan int)
	for range runtime.GOMAXPROCS(0) {
		wg.Go(func() {
			for i := range next {
				us := checked[i]
				if us.TOTPSecret != "" {
					if _, err := totp.DecodeSecret(us.TOTPSecret); err != nil {
						errs[i] = fmt.Errorf("totp_secret: %w", err)
						continue
					}
				}
				u := &store.User{ID: us.ID, Username: us.Username}
				errs[i] = applyUserSeed(u, us, now, s.hashPassword)
				users[i] = u
			}
		})
	}
	for i := range checked {
		next <- i
	}
	close(next)
	wg.Wait()
	for i, err := range errs {
		if err != nil {
			return nil, badRequest{fmt.Errorf("%s: %w", b.labels[i], err)}
		}
	}
	created, err := s.store.CreateUsers(users)
	if err != nil {
		if errors.Is(err, store.ErrExists) {
			return nil, err
		}
		return nil, badRequest{err}
	}
	res := &bulkResult{Created: len(created), Users: make([]bulkUser, len(created)), Provisioning: []scimOutcome{}}
	byTarget := map[string]int{}
	for i, u := range created {
		res.Users[i] = bulkUser{ID: u.ID, Username: u.Username}
		for _, o := range s.provisionUser(ctx, trigUserCreated, u.ID) {
			j, ok := byTarget[o.Target]
			if !ok {
				j = len(res.Provisioning)
				byTarget[o.Target] = j
				res.Provisioning = append(res.Provisioning, scimOutcome{Target: o.Target})
			}
			p := &res.Provisioning[j]
			p.Succeeded += o.Succeeded
			p.Failed += o.Failed
			p.Held = p.Held || o.Held
		}
	}
	return res, nil
}

// bulkStatus is the HTTP status for a bulk creation's error.
func bulkStatus(err error) int {
	var br badRequest
	switch {
	case errors.Is(err, store.ErrExists):
		return http.StatusConflict
	case errors.As(err, &br):
		return http.StatusBadRequest
	}
	return http.StatusInternalServerError
}

// bulkAnswer answers a test API bulk creation.
func (s *Server) bulkAnswer(w http.ResponseWriter, r *http.Request, res *bulkResult, err error) {
	if err != nil {
		st := bulkStatus(err)
		if st == http.StatusInternalServerError {
			s.log.ErrorContext(r.Context(), "bulk user creation failed", "err", err)
			testAPIError(w, st, "no user was created; see the log")
			return
		}
		testAPIError(w, st, "no user was created: "+err.Error())
		return
	}
	s.log.InfoContext(r.Context(), "users created in bulk", "count", res.Created)
	writeJSON(w, http.StatusCreated, res)
}

// parseImport reads an import as CSV or JSON.
func parseImport(b []byte, isCSV bool) (*bulkSeeds, error) {
	if isCSV {
		return parseUsersCSV(b)
	}
	return parseUsersJSON(b)
}

// handleTestUsersImport is POST /test/users/import: JSON, or CSV with
// Content-Type text/csv.
func (s *Server) handleTestUsersImport(w http.ResponseWriter, r *http.Request) {
	b, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxImportSize))
	var tooLarge *http.MaxBytesError
	if errors.As(err, &tooLarge) {
		testAPIError(w, http.StatusBadRequest, errImportTooLarge.Error())
		return
	}
	if err != nil {
		testAPIError(w, http.StatusBadRequest, "reading the body: "+err.Error())
		return
	}
	ct := strings.ToLower(strings.TrimSpace(strings.Split(r.Header.Get("Content-Type"), ";")[0]))
	seeds, err := parseImport(b, ct == "text/csv")
	if err != nil {
		testAPIError(w, http.StatusBadRequest, "no user was created: "+err.Error())
		return
	}
	res, err := s.bulkCreate(r.Context(), seeds)
	s.bulkAnswer(w, r, res, err)
}

// handleTestUsersGenerate is POST /test/users/generate.
func (s *Server) handleTestUsersGenerate(w http.ResponseWriter, r *http.Request) {
	var req generateRequest
	if !decodeTestBody(w, r, &req, false) {
		return
	}
	seeds, err := req.seeds()
	if err != nil {
		testAPIError(w, http.StatusBadRequest, "no user was created: "+err.Error())
		return
	}
	res, err := s.bulkCreate(r.Context(), seeds)
	s.bulkAnswer(w, r, res, err)
}
