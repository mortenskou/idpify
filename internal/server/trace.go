package server

// W3C Trace Context (https://www.w3.org/TR/trace-context/): a valid
// traceparent on a request puts its trace ID in the request's log lines,
// and the calls IdPify makes to apps while handling it continue the trace
// with a new parent ID. IdPify exports no spans and starts no traces.

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"io"
	"net/http"
	"strings"
)

// maxTraceState is the longest tracestate passed on: 32 members of at
// most 256 characters would allow more, but the specification lets a
// vendor drop a header over 512 characters.
const maxTraceState = 512

// traceContext is a request's trace: its trace ID and flags, and the
// tracestate it came with.
type traceContext struct {
	TraceID, Flags, State string
}

// parseTraceContext reads traceparent and tracestate. Only version 00 in
// its exact form is accepted: lower-case hex, neither ID all zeros. A
// header that does not parse is ignored, as the specification requires.
func parseTraceContext(h http.Header) *traceContext {
	vs := h.Values("traceparent")
	if len(vs) != 1 {
		return nil
	}
	v := vs[0]
	if len(v) != 55 || v[2] != '-' || v[35] != '-' || v[52] != '-' || v[:2] != "00" {
		return nil
	}
	trace, parent, flags := v[3:35], v[36:52], v[53:]
	if !lowerHex(trace) || !lowerHex(parent) || !lowerHex(flags) || allZero(trace) || allZero(parent) {
		return nil
	}
	tc := &traceContext{TraceID: trace, Flags: flags}
	if st := strings.Join(h.Values("tracestate"), ","); len(st) <= maxTraceState {
		tc.State = st
	}
	return tc
}

func lowerHex(s string) bool {
	for i := 0; i < len(s); i++ {
		if c := s[i]; !('0' <= c && c <= '9' || 'a' <= c && c <= 'f') {
			return false
		}
	}
	return true
}

func allZero(s string) bool { return strings.Trim(s, "0") == "" }

// header is the traceparent of an outbound call: the same trace and
// flags, a new parent ID.
func (tc *traceContext) header() string {
	var b [8]byte
	for {
		rand.Read(b[:])
		if b != [8]byte{} {
			break
		}
	}
	return "00-" + tc.TraceID + "-" + hex.EncodeToString(b[:]) + "-" + tc.Flags
}

// outboundRequest is a request to an app made while handling the request
// whose context ctx is (context.Background() outside any request). It
// keeps the context's values, for the trace and the log, but not its
// cancellation: a browser that goes away does not cut a logout delivery
// or a provisioning call short; the clients' timeouts bound them.
func outboundRequest(ctx context.Context, method, url string, body io.Reader) (*http.Request, error) {
	return http.NewRequestWithContext(context.WithoutCancel(ctx), method, url, body)
}

// traceTransport continues the trace of the request an outbound call is
// made for: traceparent with a new parent ID, tracestate as received.
// Without a trace it adds nothing.
type traceTransport struct{ next http.RoundTripper }

func (t traceTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	l := reqLogOf(r.Context())
	if l == nil || l.Trace == nil {
		return t.next.RoundTrip(r)
	}
	r = r.Clone(r.Context())
	r.Header.Set("traceparent", l.Trace.header())
	if l.Trace.State != "" {
		r.Header.Set("tracestate", l.Trace.State)
	} else {
		r.Header.Del("tracestate")
	}
	return t.next.RoundTrip(r)
}
