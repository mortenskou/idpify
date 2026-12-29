package server

import (
	"log/slog"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/mortenskou/idpify/internal/config"
)

// withRotation sets a rotation schedule (keep 0: the default).
func withRotation(every, keep time.Duration) func(*config.Config) {
	return func(c *config.Config) {
		withAPI(c)
		c.Signing.Rotation = &config.KeyRotation{Every: config.Duration{Duration: every}, KeepPrevious: config.Duration{Duration: keep}}
	}
}

// Spec: signing-keys / Scheduled rotation
func TestScheduledRotation(t *testing.T) {
	t.Parallel()
	e := newEnvCfg(t, withRotation(24*time.Hour, 2*time.Hour))
	clk := e.clock()
	k1, _ := e.publishedKeys()
	clk.add(23 * time.Hour)
	e.srv.rotationTick()
	if k, _ := e.publishedKeys(); len(k) != 1 {
		t.Fatalf("rotated before it was due: %v", k)
	}
	clk.add(time.Hour)
	e.srv.rotationTick()
	k2, keys := e.publishedKeys()
	if len(k2) != 2 || k2[1] != k1[0] || k2[0] == k1[0] {
		t.Fatalf("after 24h: %v, want a new key and %v", k2, k1)
	}
	_, tok := e.token(url.Values{"grant_type": {"client_credentials"}}, "web", "web-secret")
	if at := tok["access_token"].(string); jwtKID(t, at) != k2[0] || !verifiesWith(at, keys[0]) {
		t.Fatal("not signed with the new key")
	}
	// A second tick at the same time does nothing more.
	e.srv.rotationTick()
	if k, _ := e.publishedKeys(); strings.Join(k, ",") != strings.Join(k2, ",") {
		t.Fatalf("second tick changed the keys: %v", k)
	}
}

// Spec: signing-keys / Previous key retired after the grace period
func TestScheduledRetirement(t *testing.T) {
	t.Parallel()
	// The access token lives longer than the 26 hours the clock moves, so
	// only its key decides (expiry follows the server's clock).
	e := newEnvCfg(t, func(c *config.Config) {
		withRotation(24*time.Hour, 2*time.Hour)(c)
		c.Tokens.AccessTokenTTL.Duration = 48 * time.Hour
	})
	clk := e.clock()
	_, tok := e.webTokens(webQuery)
	at := tok["access_token"].(string)
	clk.add(24 * time.Hour)
	e.srv.rotationTick()
	if st, out := e.userinfo(at); st != 200 {
		t.Fatalf("old token refused during the grace period: %d %v", st, out)
	}
	clk.add(2 * time.Hour)
	e.srv.rotationTick()
	if k, _ := e.publishedKeys(); len(k) != 1 {
		t.Fatalf("previous key still published: %v", k)
	}
	st, out := e.userinfo(at)
	wantOAuthError(t, "userinfo", st, out, 401, "invalid_token")
}

// Spec: signing-keys / Default grace period
func TestScheduledRetirementDefault(t *testing.T) {
	t.Parallel()
	e := newEnvCfg(t, func(c *config.Config) {
		withRotation(24*time.Hour, 0)(c)
		c.Tokens.AccessTokenTTL.Duration, c.Tokens.IDTokenTTL.Duration = time.Hour, 3*time.Hour
	})
	clk := e.clock()
	clk.add(24 * time.Hour)
	e.srv.rotationTick()
	clk.add(2 * time.Hour)
	e.srv.rotationTick()
	if k, _ := e.publishedKeys(); len(k) != 2 {
		t.Fatalf("retired after 2h: %v", k)
	}
	clk.add(time.Hour)
	e.srv.rotationTick()
	if k, _ := e.publishedKeys(); len(k) != 1 {
		t.Fatalf("not retired after 3h: %v", k)
	}
}

// Spec: signing-keys / Nothing rotates without the setting
func TestNoScheduleNoRotation(t *testing.T) {
	t.Parallel()
	e := newEnvCfg(t, withAPI)
	clk := e.clock()
	k1, _ := e.publishedKeys()
	clk.add(365 * 24 * time.Hour)
	e.srv.rotationTick()
	if k, _ := e.publishedKeys(); strings.Join(k, ",") != strings.Join(k1, ",") {
		t.Fatalf("keys changed: %v -> %v", k1, k)
	}
	// A manual rotation's previous key stays until retired by hand.
	e.keysCall("rotate")
	clk.add(365 * 24 * time.Hour)
	e.srv.rotationTick()
	if k, _ := e.publishedKeys(); len(k) != 2 {
		t.Fatalf("previous key retired without a schedule: %v", k)
	}
}

// Spec: signing-keys / Manual rotation restarts the schedule
func TestManualRotationRestartsSchedule(t *testing.T) {
	t.Parallel()
	e := newEnvCfg(t, withRotation(24*time.Hour, 2*time.Hour))
	clk := e.clock()
	clk.add(20 * time.Hour)
	manual := e.keysCall("rotate")["current"]
	clk.add(23 * time.Hour)
	e.srv.rotationTick()
	if k, _ := e.publishedKeys(); k[0] != manual {
		t.Fatalf("scheduled rotation 23h after the manual one: %v", k)
	}
	clk.add(time.Hour)
	e.srv.rotationTick()
	if k, _ := e.publishedKeys(); k[0] == manual || len(k) != 2 || k[1] != manual {
		t.Fatalf("no scheduled rotation 24h after the manual one: %v", k)
	}
}

// Spec: signing-keys / Shown in the admin UI and the test API
func TestRotationScheduleShown(t *testing.T) {
	t.Parallel()
	e := newEnvCfg(t, withRotation(24*time.Hour, 2*time.Hour))
	clk := e.clock()
	clk.add(time.Hour)
	at := clk.now()
	out := e.keysCall("rotate")
	for name, want := range map[string]time.Time{"next_rotation": at.Add(24 * time.Hour), "previous_retires": at.Add(2 * time.Hour)} {
		got, err := time.Parse(time.RFC3339, out[name].(string))
		if err != nil || got.Sub(want).Abs() > time.Second {
			t.Errorf("%s %v (%v), want %s", name, out[name], err, want.Format(time.RFC3339))
		}
	}
	b, _ := e.signIn("admin", "admin-pass")
	_, page := b.get("/admin")
	for _, want := range []string{"Next rotation", at.Add(24 * time.Hour).Local().Format("2006-01-02 15:04"), "Previous keys retire", at.Add(2 * time.Hour).Local().Format("2006-01-02 15:04")} {
		if !strings.Contains(page, want) {
			t.Errorf("overview lacks %q", want)
		}
	}
	// After retiring, no retirement time.
	e.keysCall("retire")
	if out := e.keysCall("retire"); out["previous_retires"] != nil || out["next_rotation"] == nil {
		t.Errorf("after retiring: %v", out)
	}
	// Without a schedule, neither.
	e2 := newEnvCfg(t, withAPI)
	if out := e2.keysCall("rotate"); out["next_rotation"] != nil || out["previous_retires"] != nil {
		t.Errorf("without a schedule: %v", out)
	}
	b2, _ := e2.signIn("admin", "admin-pass")
	if _, page := b2.get("/admin"); strings.Contains(page, "Next rotation") {
		t.Error("overview shows a schedule without one")
	}
}

// Spec: signing-keys / Restart keeps the schedule
func TestRotationScheduleSurvivesRestart(t *testing.T) {
	t.Parallel()
	e, dir := diskEnv(t, withRotation(24*time.Hour, 2*time.Hour))
	clk := e.clock()
	clk.add(time.Hour)
	at := clk.now()
	rotated := e.keysCall("rotate")["current"]
	if _, err := os.Stat(dir + "/signing_rotation.json"); err != nil {
		t.Fatal(err)
	}
	e.mustRestart(nil)
	clk2 := &testClock{t: at.Add(10 * time.Hour)}
	e.srv.setClock(clk2.now)
	// The answer names the schedule; retiring (overdue by now) gives one.
	out := e.keysCall("retire")
	if got, _ := time.Parse(time.RFC3339, out["next_rotation"].(string)); got.Sub(at.Add(24*time.Hour)).Abs() > time.Second {
		t.Fatalf("next rotation after restart %v, want %s", out["next_rotation"], at.Add(24*time.Hour).Format(time.RFC3339))
	}
	clk2.add(13 * time.Hour)
	e.srv.rotationTick()
	if k, _ := e.publishedKeys(); k[0] != rotated {
		t.Fatalf("rotated before T+24h: %v", k)
	}
	clk2.add(time.Hour)
	e.srv.rotationTick()
	if k, _ := e.publishedKeys(); k[0] == rotated {
		t.Fatalf("no rotation at T+24h: %v", k)
	}
}

// Spec: signing-keys / A scheduled rotation that cannot be saved
func TestScheduledRotationCannotBeSaved(t *testing.T) {
	t.Parallel()
	var logs syncBuffer
	dir := filepath.Join(t.TempDir(), "data")
	e := newEnvLog(t, "", func(c *config.Config) {
		withRotation(24*time.Hour, 2*time.Hour)(c)
		c.InMemory, c.DataDir = false, dir
	}, slog.New(slog.NewTextHandler(&logs, nil)))
	clk := e.clock()
	before, _ := e.publishedKeys()
	if err := os.Chmod(dir, 0o500); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.Chmod(dir, 0o700) })
	clk.add(24 * time.Hour)
	e.srv.rotationTick()
	if k, _ := e.publishedKeys(); strings.Join(k, ",") != strings.Join(before, ",") {
		t.Fatalf("keys changed: %v -> %v", before, k)
	}
	if n := strings.Count(logs.String(), "scheduled key rotation failed"); n != 1 {
		t.Fatalf("%d failure log lines, want 1: %s", n, logs.String())
	}
	// Ticks within the minute do nothing, not even log.
	clk.add(30 * time.Second)
	e.srv.rotationTick()
	if n := strings.Count(logs.String(), "scheduled key rotation failed"); n != 1 {
		t.Fatalf("retried within the minute: %d log lines", n)
	}
	// A minute later it tries again, and succeeds once the directory is writable.
	os.Chmod(dir, 0o700)
	clk.add(30 * time.Second)
	e.srv.rotationTick()
	if k, _ := e.publishedKeys(); len(k) != 2 {
		t.Fatalf("not retried after a minute: %v", k)
	}
}
