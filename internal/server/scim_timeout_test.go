package server

import (
	"context"
	"errors"
	"net/url"
	"strings"
	"testing"
	"time"
)

// Go's HTTP client reports a request that ran out of time either as
// "Client.Timeout exceeded" or as a bare "context deadline exceeded",
// depending on which of its timers notices first. The provisioning log
// says Timeout either way.
func TestSCIMTransportErrorTimeout(t *testing.T) {
	t.Parallel()
	for _, err := range []error{
		&url.Error{Op: "Get", URL: "http://app.test/scim/v2/Users", Err: context.DeadlineExceeded},
		&url.Error{Op: "Get", URL: "http://app.test/scim/v2/Users", Err: clientTimeout{}},
	} {
		if got := scimTransportError(err, 200*time.Millisecond); !strings.Contains(got, "Timeout") || !strings.Contains(got, "200ms") {
			t.Errorf("%v: %q", err, got)
		}
	}
	refused := &url.Error{Op: "Get", URL: "http://app.test/scim/v2/Users", Err: errors.New("connection refused")}
	if got := scimTransportError(refused, time.Second); got != refused.Error() {
		t.Errorf("refused: %q", got)
	}
}

// clientTimeout stands for Go's Client.Timeout error, a net.Error whose
// Timeout is true.
type clientTimeout struct{}

func (clientTimeout) Error() string {
	return "net/http: request canceled (Client.Timeout exceeded while awaiting headers)"
}
func (clientTimeout) Timeout() bool   { return true }
func (clientTimeout) Temporary() bool { return true }
