package server

import (
	"encoding/json"
	"net/http"

	"github.com/mortenskou/idpify/docs"
)

// openAPIDocument is the test API's OpenAPI description (docs/) with its
// servers set to the issuer.
func openAPIDocument(issuer string) ([]byte, error) {
	var doc map[string]any
	if err := json.Unmarshal(docs.TestAPIOpenAPI, &doc); err != nil {
		return nil, err
	}
	doc["servers"] = []map[string]string{{"url": issuer}}
	return json.MarshalIndent(doc, "", "  ")
}

// handleTestOpenAPI is GET /test/openapi.json, served without the key: the
// description holds no secret, and tools load it by URL. It reads nothing
// from the request.
func (s *Server) handleTestOpenAPI() http.HandlerFunc {
	b, err := openAPIDocument(s.cfg.Issuer)
	return func(w http.ResponseWriter, r *http.Request) {
		if err != nil {
			s.log.ErrorContext(r.Context(), "the test API's OpenAPI description does not parse", "err", err)
			http.Error(w, "the OpenAPI description is broken; see the log", http.StatusInternalServerError)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		w.Write(b)
	}
}
