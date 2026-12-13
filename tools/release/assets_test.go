package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

var builtFiles = []string{
	"idpify_1.0.0_linux_amd64.tar.gz", "idpify_1.0.0_linux_arm64.tar.gz",
	"idpify_1.0.0_darwin_amd64.tar.gz", "idpify_1.0.0_darwin_arm64.tar.gz",
	"idpify_1.0.0_windows_amd64.zip", "idpify_1.0.0_windows_arm64.zip",
	"SHA256SUMS",
}

// runAssets builds a dist directory with builtFiles, writes the draft's
// asset names to a file and runs the assets command on them.
func runAssets(t *testing.T, draft []string) (code int, output string) {
	t.Helper()
	dist := t.TempDir()
	for _, name := range builtFiles {
		if err := os.WriteFile(filepath.Join(dist, name), []byte(name), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	names := filepath.Join(t.TempDir(), "assets.txt")
	if err := os.WriteFile(names, []byte(strings.Join(draft, "\n")+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	var so, se bytes.Buffer
	code = run([]string{"assets", "-dir", dist, "-names", names}, &so, &se)
	return code, so.String() + se.String()
}

// Spec: release / Complete draft
func TestAssetsComplete(t *testing.T) {
	if code, out := runAssets(t, builtFiles); code != 0 {
		t.Fatalf("exit %d: %s", code, out)
	}
}

// Spec: release / Draft missing a file
func TestAssetsMissing(t *testing.T) {
	draft := builtFiles[: len(builtFiles)-2 : len(builtFiles)-2]
	draft = append(draft, "SHA256SUMS")
	code, out := runAssets(t, draft)
	if code == 0 || !strings.Contains(out, "idpify_1.0.0_windows_arm64.zip") {
		t.Fatalf("exit %d, want a failure naming the missing archive: %s", code, out)
	}
	if strings.Contains(out, "linux_amd64") {
		t.Errorf("names a file that is present: %s", out)
	}
}

// Spec: release / Draft with an extra file
func TestAssetsExtra(t *testing.T) {
	code, out := runAssets(t, append(append([]string{}, builtFiles...), "notes.txt"))
	if code == 0 || !strings.Contains(out, "notes.txt") {
		t.Fatalf("exit %d, want a failure naming notes.txt: %s", code, out)
	}
}
