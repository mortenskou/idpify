package server

import (
	"testing"
	"time"
)

// The polling rules the device flow and CIBA share.
func TestPollState(t *testing.T) {
	t.Parallel()
	t0 := time.Date(2026, 12, 12, 10, 0, 0, 0, time.UTC)
	fresh := func(status string) pollState {
		return pollState{ClientID: "app", ExpiresAt: t0.Add(time.Minute), Interval: 5 * time.Second, Status: status}
	}
	polled := func(status string, ago time.Duration) pollState {
		p := fresh(status)
		p.LastPoll = t0.Add(-ago)
		return p
	}
	for _, c := range []struct {
		name         string
		st           pollState
		now          time.Time
		client       string
		want         string
		wantStatus   string
		wantInterval time.Duration
		wantLastPoll bool // LastPoll set to now
	}{
		{"first poll pending", fresh(pollPending), t0, "app", pollPending, pollPending, 5 * time.Second, true},
		{"again at the same instant", polled(pollPending, 0), t0, "app", pollSlowDown, pollPending, 10 * time.Second, true},
		{"first poll approved", fresh(pollApproved), t0, "app", pollApproved, pollRedeemed, 5 * time.Second, true},
		{"too fast", polled(pollPending, time.Second), t0, "app", pollSlowDown, pollPending, 10 * time.Second, true},
		{"too fast even when approved", polled(pollApproved, time.Second), t0, "app", pollSlowDown, pollApproved, 10 * time.Second, true},
		{"after the interval", polled(pollPending, 5*time.Second), t0, "app", pollPending, pollPending, 5 * time.Second, true},
		{"denied", polled(pollDenied, time.Minute), t0, "app", pollDenied, pollDenied, 5 * time.Second, true},
		{"approved", polled(pollApproved, time.Minute), t0, "app", pollApproved, pollRedeemed, 5 * time.Second, true},
		{"expired", fresh(pollPending), t0.Add(2 * time.Minute), "app", pollExpired, pollPending, 5 * time.Second, false},
		{"expired although approved", fresh(pollApproved), t0.Add(2 * time.Minute), "app", pollExpired, pollApproved, 5 * time.Second, false},
		{"redeemed", fresh(pollRedeemed), t0, "app", pollInvalid, pollRedeemed, 5 * time.Second, false},
		{"other client", fresh(pollApproved), t0, "other", pollInvalid, pollApproved, 5 * time.Second, false},
	} {
		st := c.st
		before := st.LastPoll
		got := st.poll(c.now, c.client)
		if got != c.want || st.Status != c.wantStatus || st.Interval != c.wantInterval {
			t.Errorf("%s: got %s, status %s, interval %s; want %s, %s, %s", c.name, got, st.Status, st.Interval, c.want, c.wantStatus, c.wantInterval)
		}
		if c.wantLastPoll && !st.LastPoll.Equal(c.now) || !c.wantLastPoll && !st.LastPoll.Equal(before) {
			t.Errorf("%s: LastPoll %s", c.name, st.LastPoll)
		}
	}
}
