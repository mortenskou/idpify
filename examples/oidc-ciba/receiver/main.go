// Command receiver stands in for a CIBA ping client's notification
// endpoint: it prints every ping it gets as one JSON line, with the bearer
// token it carried, and answers 204. A real client would check that the
// token is the client_notification_token it sent, then poll /token.
//
// Standard library only.
package main

import (
	"encoding/json"
	"flag"
	"io"
	"log"
	"net/http"
	"os"
	"strings"
)

func main() {
	listen := flag.String("listen", "127.0.0.1:3000", "address to listen on")
	flag.Parse()

	out := json.NewEncoder(os.Stdout)
	http.HandleFunc("POST /ciba", func(w http.ResponseWriter, r *http.Request) {
		body, err := io.ReadAll(io.LimitReader(r.Body, 4096))
		if err != nil {
			http.Error(w, "unreadable body", http.StatusBadRequest)
			return
		}
		var ping struct {
			AuthReqID string `json:"auth_req_id"`
		}
		if err := json.Unmarshal(body, &ping); err != nil || ping.AuthReqID == "" {
			http.Error(w, "want {\"auth_req_id\": ...}", http.StatusBadRequest)
			return
		}
		token, _ := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
		out.Encode(map[string]string{"auth_req_id": ping.AuthReqID, "bearer": token})
		w.WriteHeader(http.StatusNoContent)
	})
	log.Printf("CIBA notification endpoint on http://%s/ciba", *listen)
	log.Fatal(http.ListenAndServe(*listen, nil))
}
