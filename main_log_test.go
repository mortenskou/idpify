package main

import (
	"encoding/json"
	"net/http"
	"strings"
	"testing"
)

// The log's level and format (openspec change logging-levels).

// servedLog starts the program with the config extra (members after the
// admin block), the environment variables vars and the flags args, makes
// one request that IdPify refuses, stops it and returns the log.
func servedLog(t *testing.T, extra string, vars map[string]string, args ...string) string {
	t.Helper()
	addr := freeAddr(t)
	path := writeConfig(t, "http://"+addr, addr, `, "in_memory": true`+extra)
	_, stop := servingIn(t, envOf(t.TempDir(), vars), addr, append([]string{"-config", path}, args...)...)
	res, err := http.Get("http://" + addr + "/authorize?client_id=nobody")
	if err != nil {
		t.Fatal(err)
	}
	res.Body.Close()
	if res.StatusCode != 400 {
		t.Fatalf("refused request: %d", res.StatusCode)
	}
	_, logs := stop()
	return logs
}

// Spec: operation / Debug level from the file
func TestRunLogLevelFromFile(t *testing.T) {
	t.Parallel()
	if logs := servedLog(t, `, "log": {"level": "debug"}`, nil); !strings.Contains(logs, "level=DEBUG msg=refused") {
		t.Errorf("no refusal line at debug:\n%s", logs)
	}
	if logs := servedLog(t, "", nil); strings.Contains(logs, "level=DEBUG") {
		t.Errorf("debug lines by default:\n%s", logs)
	}
}

// Spec: operation / JSON format
func TestRunLogJSON(t *testing.T) {
	t.Parallel()
	logs := servedLog(t, `, "log": {"format": "json"}`, nil)
	n := 0
	for _, l := range strings.Split(strings.TrimSpace(logs), "\n") {
		var rec map[string]any
		if err := json.Unmarshal([]byte(l), &rec); err != nil {
			t.Fatalf("not a JSON line: %q", l)
		}
		if rec["time"] == nil || rec["level"] == nil || rec["msg"] == nil {
			t.Errorf("line without time, level or msg: %q", l)
		}
		n++
	}
	if n < 2 || !strings.Contains(logs, `"msg":"http"`) {
		t.Errorf("%d lines:\n%s", n, logs)
	}
}

// Spec: operation / Variable and flag override the file
func TestRunLogOverrides(t *testing.T) {
	t.Parallel()
	file := `, "log": {"level": "info", "format": "json"}`
	logs := servedLog(t, file, map[string]string{"IDPIFY_LOG_LEVEL": "debug", "IDPIFY_LOG_FORMAT": "text"})
	if !strings.Contains(logs, "level=DEBUG msg=refused") {
		t.Errorf("variables did not win over the file:\n%s", logs)
	}
	logs = servedLog(t, file, map[string]string{"IDPIFY_LOG_LEVEL": "debug"}, "-log-level", "warn", "-log-format", "text")
	if strings.Contains(logs, "level=INFO") || strings.Contains(logs, "level=DEBUG") || strings.Contains(logs, `"level":`) {
		t.Errorf("the flags did not win:\n%s", logs)
	}
}

// Spec: operation / Refused log settings
func TestRunLogRefused(t *testing.T) {
	t.Parallel()
	for _, c := range []struct {
		name  string
		extra string
		vars  map[string]string
		args  []string
		code  int
		want  []string
	}{
		{"file level", `, "log": {"level": "verbose"}`, nil, nil, 1, []string{"log.level", "verbose", "debug, info, warn, error"}},
		{"file format", `, "log": {"format": "xml"}`, nil, nil, 1, []string{"log.format", "text, json"}},
		{"flag", "", nil, []string{"-log-format", "xml"}, 2, []string{"-log-format", "xml", "text, json"}},
		{"variable", "", map[string]string{"IDPIFY_LOG_LEVEL": "loud"}, nil, 1, []string{"IDPIFY_LOG_LEVEL", "loud", "debug, info, warn, error"}},
	} {
		path := writeConfig(t, "http://localhost:8080", "127.0.0.1:0", `, "in_memory": true`+c.extra)
		code, logs := exitsIn(t, envOf(t.TempDir(), c.vars), append([]string{"-config", path}, c.args...)...)
		if code != c.code {
			t.Errorf("%s: exit %d, want %d; log:\n%s", c.name, code, c.code, logs)
		}
		for _, w := range c.want {
			if !strings.Contains(logs, w) {
				t.Errorf("%s: the message does not name %q:\n%s", c.name, w, logs)
			}
		}
	}
}
