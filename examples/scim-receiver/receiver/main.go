// Command receiver is a small SCIM 2.0 server, the kind an app offers for
// provisioning: users and groups in memory under /scim/v2, a bearer token
// required, every request logged. It understands what IdPify (and Entra
// ID) send: lookups by filter, POST, PATCH in both the standard and the
// Entra style, and DELETE.
//
// Standard library only. Not a complete SCIM server: no paging, sorting,
// PUT or bulk operations.
package main

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"flag"
	"fmt"
	"log"
	"net/http"
	"os"
	"regexp"
	"strconv"
	"strings"
	"sync"
)

const (
	userSchema  = "urn:ietf:params:scim:schemas:core:2.0:User"
	groupSchema = "urn:ietf:params:scim:schemas:core:2.0:Group"
	listSchema  = "urn:ietf:params:scim:api:messages:2.0:ListResponse"
	patchSchema = "urn:ietf:params:scim:api:messages:2.0:PatchOp"
	errorSchema = "urn:ietf:params:scim:api:messages:2.0:Error"
)

type resource = map[string]any

type store struct {
	mu     sync.Mutex
	users  map[string]resource
	groups map[string]resource
}

func main() {
	listen := flag.String("listen", "127.0.0.1:3000", "address to listen on")
	flag.Parse()
	token := os.Getenv("SCIM_TOKEN")
	if token == "" {
		log.Fatal("set SCIM_TOKEN, the bearer token IdPify must send")
	}
	s := &store{users: map[string]resource{}, groups: map[string]resource{}}

	mux := http.NewServeMux()
	for _, kind := range []string{"Users", "Groups"} {
		mux.HandleFunc("GET /scim/v2/"+kind, s.list(kind))
		mux.HandleFunc("POST /scim/v2/"+kind, s.create(kind))
		mux.HandleFunc("GET /scim/v2/"+kind+"/{id}", s.get(kind))
		mux.HandleFunc("PATCH /scim/v2/"+kind+"/{id}", s.patch(kind))
		mux.HandleFunc("DELETE /scim/v2/"+kind+"/{id}", s.delete(kind))
	}
	h := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		rec := &recorder{ResponseWriter: w, status: 200}
		if r.Header.Get("Authorization") != "Bearer "+token {
			scimError(rec, http.StatusUnauthorized, "a valid bearer token is required")
		} else {
			mux.ServeHTTP(rec, r)
		}
		log.Printf("%s %s %d", r.Method, r.URL.RequestURI(), rec.status)
	})
	log.Printf("SCIM receiver on %s", *listen)
	log.Fatal(http.ListenAndServe(*listen, h))
}

type recorder struct {
	http.ResponseWriter
	status int
}

func (r *recorder) WriteHeader(status int) {
	r.status = status
	r.ResponseWriter.WriteHeader(status)
}

func (s *store) table(kind string) map[string]resource {
	if kind == "Users" {
		return s.users
	}
	return s.groups
}

var filterRE = regexp.MustCompile(`^(userName|displayName|externalId) eq "([^"]*)"$`)

func (s *store) list(kind string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		s.mu.Lock()
		defer s.mu.Unlock()
		var attr, value string
		if f := r.URL.Query().Get("filter"); f != "" {
			m := filterRE.FindStringSubmatch(f)
			if m == nil {
				scimError(w, http.StatusBadRequest, "unsupported filter: "+f)
				return
			}
			attr, value = m[1], m[2]
		}
		found := []resource{}
		for _, res := range s.table(kind) {
			if attr == "" || matches(res[attr], value, attr == "userName") {
				found = append(found, res)
			}
		}
		write(w, http.StatusOK, resource{"schemas": []string{listSchema}, "totalResults": len(found),
			"startIndex": 1, "itemsPerPage": len(found), "Resources": found})
	}
}

// matches compares a string attribute; userName is case-insensitive in SCIM.
func matches(v any, want string, fold bool) bool {
	s, _ := v.(string)
	if fold {
		return strings.EqualFold(s, want)
	}
	return s == want
}

func (s *store) create(kind string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		var res resource
		if err := json.NewDecoder(r.Body).Decode(&res); err != nil {
			scimError(w, http.StatusBadRequest, "body is not JSON")
			return
		}
		key, schema := "userName", userSchema
		if kind == "Groups" {
			key, schema = "displayName", groupSchema
		}
		name, _ := res[key].(string)
		if name == "" {
			scimError(w, http.StatusBadRequest, key+" is required")
			return
		}
		s.mu.Lock()
		defer s.mu.Unlock()
		for _, other := range s.table(kind) {
			if matches(other[key], name, kind == "Users") {
				scimError(w, http.StatusConflict, key+" is taken")
				return
			}
		}
		b := make([]byte, 8)
		rand.Read(b)
		id := hex.EncodeToString(b)
		res["id"] = id
		res["meta"] = resource{"resourceType": strings.TrimSuffix(kind, "s"), "location": "/scim/v2/" + kind + "/" + id}
		if res["schemas"] == nil {
			res["schemas"] = []string{schema}
		}
		s.table(kind)[id] = res
		write(w, http.StatusCreated, res)
	}
}

func (s *store) get(kind string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		s.mu.Lock()
		defer s.mu.Unlock()
		res, ok := s.table(kind)[r.PathValue("id")]
		if !ok {
			scimError(w, http.StatusNotFound, "no such resource")
			return
		}
		write(w, http.StatusOK, res)
	}
}

func (s *store) delete(kind string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		s.mu.Lock()
		defer s.mu.Unlock()
		id := r.PathValue("id")
		if _, ok := s.table(kind)[id]; !ok {
			scimError(w, http.StatusNotFound, "no such resource")
			return
		}
		delete(s.table(kind), id)
		w.WriteHeader(http.StatusNoContent)
	}
}

var memberFilterRE = regexp.MustCompile(`^members\[value eq "([^"]*)"\]$`)

// patch applies a PatchOp. Ops are matched in any letter case (Entra sends
// "Replace"), and "True"/"False" strings count as booleans, as Entra sends
// them without its compliance fixes.
func (s *store) patch(kind string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		var body struct {
			Operations []struct {
				Op    string `json:"op"`
				Path  string `json:"path"`
				Value any    `json:"value"`
			} `json:"Operations"`
		}
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			scimError(w, http.StatusBadRequest, "body is not a PatchOp")
			return
		}
		s.mu.Lock()
		defer s.mu.Unlock()
		res, ok := s.table(kind)[r.PathValue("id")]
		if !ok {
			scimError(w, http.StatusNotFound, "no such resource")
			return
		}
		for _, op := range body.Operations {
			v := op.Value
			if str, ok := v.(string); ok && (str == "True" || str == "False") {
				v = str == "True"
			}
			switch o := strings.ToLower(op.Op); {
			case op.Path == "members" && o == "add":
				res["members"] = append(members(res), values(v)...)
			case op.Path == "members" && o == "remove":
				res["members"] = without(members(res), values(v)...)
			case memberFilterRE.MatchString(op.Path) && o == "remove":
				res["members"] = without(members(res), memberFilterRE.FindStringSubmatch(op.Path)[1])
			case o == "add" || o == "replace":
				set(res, op.Path, v)
			case o == "remove":
				set(res, op.Path, nil)
			default:
				scimError(w, http.StatusBadRequest, "unsupported op "+op.Op)
				return
			}
		}
		write(w, http.StatusOK, res)
	}
}

// set sets (or, with nil, removes) an attribute by its PATCH path: a plain
// name, "name.givenName", the work email, or an extension's
// "urn:...:attribute".
func set(res resource, path string, v any) {
	switch {
	case path == `emails[type eq "work"].value`:
		if v == nil {
			delete(res, "emails")
		} else {
			res["emails"] = []resource{{"type": "work", "value": v, "primary": true}}
		}
		return
	case strings.HasPrefix(path, "urn:"):
		i := strings.LastIndex(path, ":")
		ext, _ := res[path[:i]].(map[string]any)
		if ext == nil {
			ext = map[string]any{}
			res[path[:i]] = ext
		}
		setKey(ext, path[i+1:], v)
		return
	}
	if parent, child, ok := strings.Cut(path, "."); ok {
		sub, _ := res[parent].(map[string]any)
		if sub == nil {
			sub = map[string]any{}
			res[parent] = sub
		}
		setKey(sub, child, v)
		return
	}
	setKey(res, path, v)
}

func setKey(m map[string]any, k string, v any) {
	if v == nil {
		delete(m, k)
	} else {
		m[k] = v
	}
}

func members(res resource) []any {
	m, _ := res["members"].([]any)
	return m
}

func values(v any) []any {
	list, _ := v.([]any)
	return list
}

// without returns the members whose value is none of the given IDs (or
// member objects).
func without(list []any, remove ...any) []any {
	drop := map[string]bool{}
	for _, r := range remove {
		switch r := r.(type) {
		case string:
			drop[r] = true
		case map[string]any:
			id, _ := r["value"].(string)
			drop[id] = true
		}
	}
	out := []any{}
	for _, m := range list {
		if mm, ok := m.(map[string]any); ok && drop[fmt.Sprint(mm["value"])] {
			continue
		}
		out = append(out, m)
	}
	return out
}

func write(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/scim+json")
	w.WriteHeader(status)
	json.NewEncoder(w).Encode(v)
}

func scimError(w http.ResponseWriter, status int, detail string) {
	write(w, status, resource{"schemas": []string{errorSchema}, "status": strconv.Itoa(status), "detail": detail})
}
