package server

import (
	"bytes"
	"encoding/json"
	"net/http"
	"slices"
)

// providerErrors gives the token endpoint and revocation a writer that
// answers errors in the profile's provider's form at its paths
// (errorForm), or nil. The handler writes to it and calls flush last; the
// original description still reaches the request's log line (Unwrap).
func (s *Server) providerErrors(w http.ResponseWriter, r *http.Request) *bufferedWriter {
	if s.prof.errorForm == nil || !s.onProviderSurface(r) {
		return nil
	}
	return &bufferedWriter{s: s, out: w, header: http.Header{}}
}

// bufferedWriter holds an answer so that flush can rewrite an error.
type bufferedWriter struct {
	s      *Server
	out    http.ResponseWriter
	header http.Header
	status int
	body   bytes.Buffer
}

func (b *bufferedWriter) Header() http.Header         { return b.header }
func (b *bufferedWriter) Unwrap() http.ResponseWriter { return b.out }
func (b *bufferedWriter) WriteHeader(status int) {
	if b.status == 0 {
		b.status = status
	}
}
func (b *bufferedWriter) Write(p []byte) (int, error) {
	if b.status == 0 {
		b.status = http.StatusOK
	}
	return b.body.Write(p)
}

// flush sends the answer: an error (a JSON object with an error member,
// status 400 or more) in the profile's form, anything else as written.
func (b *bufferedWriter) flush() {
	w := b.out
	for k, v := range b.header {
		w.Header()[k] = slices.Clone(v)
	}
	var e struct {
		Error string `json:"error"`
		Desc  string `json:"error_description"`
	}
	if b.status >= 400 && json.Unmarshal(b.body.Bytes(), &e) == nil && e.Error != "" {
		status, body := b.s.prof.errorForm(b.s, b.status, e.Error, e.Desc)
		if body == nil {
			body = map[string]string{"error": e.Error}
		}
		if status != b.status {
			w.Header().Del("WWW-Authenticate")
		}
		w.Header().Del("Content-Length")
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Cache-Control", "no-store")
		w.WriteHeader(status)
		_ = json.NewEncoder(w).Encode(body)
		return
	}
	if b.status != 0 {
		w.WriteHeader(b.status)
	}
	_, _ = w.Write(b.body.Bytes())
}
