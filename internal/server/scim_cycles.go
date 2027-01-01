package server

import (
	"context"
	"sync"
	"time"

	"github.com/mortenskou/idpify/internal/config"
	"github.com/mortenskou/idpify/internal/store"
)

// Scheduled provisioning cycles and quarantine, as Entra ID's provisioning
// service has them: a target with a cycle interval is fully synchronised
// on its own, and one whose syncs keep failing is put in quarantine and
// retried on Entra's schedule. The schedule is in memory: a start or a
// reset begins it again.

// Quarantine reasons, as Entra ID's provisioning job reports them.
const (
	// reasonCredentials: the app refused the credentials (401).
	reasonCredentials = "EncounteredQuarantineException"
	// reasonFailures: more than 40% of a sync's requests failed.
	reasonFailures = "EncounteredEscrowProportionThreshold"
)

// quarantineLimit is how long a target stays in quarantine before it is
// switched off: 28 days after the first failure, as Entra disables a job.
const quarantineLimit = 28 * 24 * time.Hour

// retryAt is when the nth retry (from 1) of a quarantine runs, after its
// first failure: 6, 12 and 24 hours, then every 24 hours (Entra's
// schedule).
func retryAt(n int) time.Duration {
	switch n {
	case 1:
		return 6 * time.Hour
	case 2:
		return 12 * time.Hour
	}
	return time.Duration(n-2) * 24 * time.Hour
}

// nextRetry is when a quarantine's next retry runs.
func (q *quarantine) nextRetry() time.Time { return q.Since.Add(retryAt(q.Retries + 1)) }

// cycleState is one target's schedule.
type cycleState struct {
	// base is when the interval counts from: the last full sync, or the
	// start, the reset or the setting's change.
	base time.Time
	// every is the cycle interval base belongs to; a change starts again.
	every string
	quar  *quarantine
}

// quarantine is a target's quarantine: since the first failing sync, why,
// and how many retries have run.
type quarantine struct {
	Since   time.Time
	Reason  string
	Retries int
}

// cycleSchedule holds every target's schedule.
type cycleSchedule struct {
	mu sync.Mutex
	m  map[string]*cycleState
}

func newCycleSchedule() *cycleSchedule { return &cycleSchedule{m: map[string]*cycleState{}} }

// startCycles begins every target's schedule at now and ends every
// quarantine (at start and reset).
func (s *Server) startCycles() {
	now := s.now()
	s.cycles.mu.Lock()
	defer s.cycles.mu.Unlock()
	s.cycles.m = map[string]*cycleState{}
	for _, t := range s.store.Targets() {
		s.cycles.m[t.ID] = &cycleState{base: now, every: t.CycleInterval}
	}
}

// scheduleTarget begins a target's schedule again when its interval
// changed or it has none yet (after the target form or a new target).
func (s *Server) scheduleTarget(t *store.ProvisioningTarget) {
	s.cycles.mu.Lock()
	defer s.cycles.mu.Unlock()
	if st := s.cycles.m[t.ID]; st == nil || st.every != t.CycleInterval {
		s.cycles.m[t.ID] = &cycleState{base: s.now(), every: t.CycleInterval}
	}
}

// cycleOf returns a copy of a target's schedule.
func (s *Server) cycleOf(t *store.ProvisioningTarget) cycleState {
	s.scheduleTarget(t)
	s.cycles.mu.Lock()
	defer s.cycles.mu.Unlock()
	st := *s.cycles.m[t.ID]
	if st.quar != nil {
		q := *st.quar
		st.quar = &q
	}
	return st
}

// fullSync runs a full sync of a target with a trigger and starts the
// target's interval again from its start. For a target with a cycle
// interval the sync is judged: a failing one starts a quarantine (or keeps
// the one running), any other that sent something ends it.
func (s *Server) fullSync(ctx context.Context, t *store.ProvisioningTarget, trigger string, restart bool) scimOutcome {
	start := s.now()
	out := s.runTarget(ctx, t, trigger, func(r *scimRun) { r.fullSync(restart) })
	s.cycles.mu.Lock()
	defer s.cycles.mu.Unlock()
	st := s.cycles.m[t.ID]
	if st == nil {
		return out
	}
	st.base = start
	if config.CycleDuration(t.CycleInterval) == 0 || out.Succeeded+out.Failed == 0 {
		return out
	}
	switch reason := failing(out); {
	case reason == "":
		if st.quar != nil {
			s.log.InfoContext(ctx, "SCIM provisioning: the target left quarantine", "target", t.ID)
		}
		st.quar = nil
	case st.quar == nil:
		st.quar = &quarantine{Since: start, Reason: reason}
		s.log.WarnContext(ctx, "SCIM provisioning: the target is in quarantine", "target", t.ID, "reason", reason)
	default:
		st.quar.Reason = reason
	}
	return out
}

// failing gives the quarantine reason of a sync, "" when it did not fail:
// a 401, or more than 40% of its requests failed (Entra's rules).
func failing(out scimOutcome) string {
	switch {
	case out.denied:
		return reasonCredentials
	case out.Failed*10 > (out.Succeeded+out.Failed)*4:
		return reasonFailures
	}
	return ""
}

// inQuarantine reports whether a target is in quarantine.
func (s *Server) inQuarantine(id string) bool {
	s.cycles.mu.Lock()
	defer s.cycles.mu.Unlock()
	st := s.cycles.m[id]
	return st != nil && st.quar != nil
}

// endQuarantine ends a target's quarantine (Restart provisioning).
func (s *Server) endQuarantine(id string) {
	s.cycles.mu.Lock()
	defer s.cycles.mu.Unlock()
	if st := s.cycles.m[id]; st != nil {
		st.quar = nil
	}
}

// cycleTick runs the cycles that are due, at most one action per target.
// The cycle loop calls it every second, POST /test/clock before it
// answers, and tests after moving the clock.
func (s *Server) cycleTick() {
	s.cycleMu.Lock()
	defer s.cycleMu.Unlock()
	for _, t := range s.store.Targets() {
		every := config.CycleDuration(t.CycleInterval)
		if t.Disabled || every == 0 {
			continue
		}
		st, now := s.cycleOf(t), s.now()
		switch q := st.quar; {
		case q == nil:
			if !now.Before(st.base.Add(every)) {
				s.fullSync(context.Background(), t, trigCycle, false)
			}
		case !now.Before(q.Since.Add(quarantineLimit)):
			s.switchOffQuarantined(t.ID)
		case !now.Before(q.nextRetry()):
			// After a jump of the clock past several retry times, one
			// retry runs and the next is the next on the schedule.
			n := q.Retries + 1
			for !now.Before(q.Since.Add(retryAt(n + 1))) {
				n++
			}
			s.cycles.mu.Lock()
			if cur := s.cycles.m[t.ID]; cur != nil && cur.quar != nil {
				cur.quar.Retries = n
			}
			s.cycles.mu.Unlock()
			s.fullSync(context.Background(), t, trigRetry, false)
		}
	}
}

// switchOffQuarantined switches off a target that has been in quarantine
// for quarantineLimit, as Entra disables the job, and ends the quarantine.
func (s *Server) switchOffQuarantined(id string) {
	mu := s.targetLock(id)
	mu.Lock()
	defer mu.Unlock()
	t, err := s.store.Target(id)
	if err != nil {
		return
	}
	t.Disabled = true
	if err := s.store.PutTarget(t, false); err != nil {
		s.log.Error("SCIM provisioning: switching off the quarantined target failed", "target", id, "err", err)
		return
	}
	s.endQuarantine(id)
	s.log.Warn("SCIM provisioning: the target was in quarantine for 28 days and is switched off", "target", id)
}

// cycleLoop runs the cycles until the server closes.
func (s *Server) cycleLoop() {
	tk := time.NewTicker(time.Second)
	defer tk.Stop()
	for {
		select {
		case <-tk.C:
			s.cycleTick()
		case <-s.done:
			return
		}
	}
}

// provisioningStatus is a target's schedule and quarantine, for the admin
// pages and GET /test/provisioning/{target}.
type provisioningStatus struct {
	Target        string `json:"target"`
	Enabled       bool   `json:"enabled"`
	CycleInterval string `json:"cycle_interval"`
	// NextCycle is when the next regular cycle runs: nil without cycles,
	// switched off or in quarantine.
	NextCycle  *time.Time      `json:"next_cycle"`
	Quarantine *quarantineView `json:"quarantine"`
}

type quarantineView struct {
	Since     time.Time `json:"since"`
	Reason    string    `json:"reason"`
	NextRetry time.Time `json:"next_retry"`
	// Ends is when the target is switched off if it is still failing.
	Ends time.Time `json:"switched_off_at"`
}

func (s *Server) provisioningStatus(t *store.ProvisioningTarget) provisioningStatus {
	out := provisioningStatus{Target: t.ID, Enabled: !t.Disabled, CycleInterval: t.CycleInterval}
	every := config.CycleDuration(t.CycleInterval)
	if t.Disabled || every == 0 {
		return out
	}
	st := s.cycleOf(t)
	if q := st.quar; q != nil {
		out.Quarantine = &quarantineView{Since: q.Since.UTC(), Reason: q.Reason, NextRetry: q.nextRetry().UTC(), Ends: q.Since.Add(quarantineLimit).UTC()}
		return out
	}
	next := st.base.Add(every).UTC()
	out.NextCycle = &next
	return out
}
