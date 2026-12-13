package server

import "time"

// Polling at the token endpoint, shared by the device flow (device.go) and
// CIBA (ciba.go), so the two cannot drift: the same order of checks, the
// same slow_down arithmetic, and single use.

// Poll states and results. A state is pending, approved, denied or
// redeemed; a poll's result is one of those or invalid, expired or
// slow_down.
const (
	pollPending  = "pending"
	pollApproved = "approved"
	pollDenied   = "denied"
	pollRedeemed = "redeemed"
	pollInvalid  = "invalid_grant"
	pollExpired  = "expired_token"
	pollSlowDown = "slow_down"
)

// pollState is what a polled grant (a device code, a CIBA request) keeps
// about its polling.
type pollState struct {
	ClientID            string
	ExpiresAt, LastPoll time.Time
	Interval            time.Duration
	Status              string
}

// poll applies a poll by clientID at now and returns its result. A poll
// sooner than the interval after the previous one adds 5 seconds to the
// interval; the first poll is never too fast (MSAL polls right away). An
// approved grant becomes redeemed when the poll gets it, so it is used
// once, also against a concurrent poll (call poll under the cache's lock).
func (p *pollState) poll(now time.Time, clientID string) string {
	var result string
	switch {
	case p.ClientID != clientID || p.Status == pollRedeemed:
		return pollInvalid
	case now.After(p.ExpiresAt):
		return pollExpired
	case !p.LastPoll.IsZero() && now.Sub(p.LastPoll) < p.Interval:
		p.Interval += 5 * time.Second
		result = pollSlowDown
	default:
		result = p.Status
	}
	p.LastPoll = now
	if result == pollApproved {
		p.Status = pollRedeemed
	}
	return result
}

// waiting reports whether the grant still waits for the user's answer.
func (p *pollState) waiting(now time.Time) bool {
	return p.Status == pollPending && !now.After(p.ExpiresAt)
}
