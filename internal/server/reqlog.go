package server

// Request IDs and refusal notes for the log: every request gets an ID
// (X-Request-Id, kept from the request when it is safe), every log line
// written with the request's context carries it, and the first refusal
// written for a request is logged at debug level after the answer.

import (
	"context"
	"log/slog"
	"net/http"
	"regexp"
	"sync"
	"time"

	"github.com/mortenskou/idpify/internal/store"
)

// requestIDHeader names the request ID, in requests and answers.
const requestIDHeader = "X-Request-Id"

// safeRequestID is the form an incoming request ID must have to be kept:
// nothing that could start a new log field or line, or markup.
var safeRequestID = regexp.MustCompile(`^[A-Za-z0-9._-]{1,64}$`)

// reqLog is what the log knows about one request.
type reqLog struct {
	ID string
	// Trace is the request's W3C trace context, nil without a valid
	// traceparent. Set before the handler runs and never changed.
	Trace *traceContext

	mu     sync.Mutex
	client string
	noted  bool
	code   string
	desc   string
}

type reqLogKey struct{}

// reqLogOf is the request's log record, or nil outside a request.
func reqLogOf(ctx context.Context) *reqLog {
	l, _ := ctx.Value(reqLogKey{}).(*reqLog)
	return l
}

// newRequestID keeps a safe incoming request ID or makes one.
func newRequestID(r *http.Request) string {
	if v := r.Header.Get(requestIDHeader); safeRequestID.MatchString(v) {
		return v
	}
	return store.RandomToken(12)
}

// noteClient records the client a request named, for its log lines.
func noteClient(r *http.Request, id string) {
	if l := reqLogOf(r.Context()); l != nil && id != "" {
		l.mu.Lock()
		l.client = id
		l.mu.Unlock()
	}
}

// noteRefusal records why the answer written to w refuses the request: an
// error code and its description as the client is told them. The first
// note of a request counts.
func noteRefusal(w http.ResponseWriter, code, desc string) {
	for w != nil {
		if sw, ok := w.(*statusWriter); ok {
			if l := sw.log; l != nil {
				l.mu.Lock()
				if !l.noted {
					l.noted, l.code, l.desc = true, code, desc
				}
				l.mu.Unlock()
			}
			return
		}
		u, ok := w.(interface{ Unwrap() http.ResponseWriter })
		if !ok {
			return
		}
		w = u.Unwrap()
	}
}

// contextHandler adds the request ID to every record logged with a
// request's context.
type contextHandler struct{ slog.Handler }

func (h contextHandler) Handle(ctx context.Context, rec slog.Record) error {
	if l := reqLogOf(ctx); l != nil {
		rec.AddAttrs(slog.String("request_id", l.ID))
		if l.Trace != nil {
			rec.AddAttrs(slog.String("trace_id", l.Trace.TraceID))
		}
	}
	return h.Handler.Handle(ctx, rec)
}

func (h contextHandler) WithAttrs(a []slog.Attr) slog.Handler {
	return contextHandler{h.Handler.WithAttrs(a)}
}

func (h contextHandler) WithGroup(name string) slog.Handler {
	return contextHandler{h.Handler.WithGroup(name)}
}

// logRequest writes the request's lines after its answer: the refusal at
// debug level when it was refused, and the request line when configured.
func (s *Server) logRequest(r *http.Request, sw *statusWriter, dur time.Duration) {
	l := sw.log
	l.mu.Lock()
	client, noted, code, desc := l.client, l.noted, l.code, l.desc
	l.mu.Unlock()
	ctx := r.Context()
	if noted || sw.status >= 400 {
		attrs := []any{"status", sw.status}
		if code != "" {
			attrs = append(attrs, "error", code)
		}
		if desc != "" {
			attrs = append(attrs, "error_description", desc)
		}
		if client != "" {
			attrs = append(attrs, "client_id", client)
		}
		s.log.DebugContext(ctx, "refused", attrs...)
	}
	if s.cfg.LogRequests() {
		attrs := []any{"method", r.Method, "path", r.URL.Path, "status", sw.status, "dur", dur}
		if client != "" {
			attrs = append(attrs, "client_id", client)
		}
		s.log.InfoContext(ctx, "http", attrs...)
	}
}

// noteJSONRefusal notes an error answer in JSON: a value with a string
// "error" member, and "error_description" when it has one. Other shapes
// (Google's error objects) are logged with their status only.
func noteJSONRefusal(w http.ResponseWriter, v any) {
	var code, desc string
	switch m := v.(type) {
	case map[string]string:
		code, desc = m["error"], m["error_description"]
	case map[string]any:
		code, _ = m["error"].(string)
		desc, _ = m["error_description"].(string)
	}
	if code != "" {
		noteRefusal(w, code, desc)
	}
}
