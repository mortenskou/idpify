package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// refusedByMeta checks that meta and the meta command refuse tag, print
// nothing on stdout, and name the tag and every fragment in the message.
func refusedByMeta(t *testing.T, tag string, fragments ...string) {
	t.Helper()
	m, err := meta(tag, image, nil)
	if err == nil {
		t.Errorf("%s: accepted, want refused", tag)
		return
	}
	for _, f := range append([]string{tag}, fragments...) {
		if !strings.Contains(err.Error(), f) {
			t.Errorf("%s: error %q does not name %q", tag, err, f)
		}
	}
	if s := m.String(); s != "" {
		t.Errorf("%s: printed %q", tag, s)
	}
	var out, errOut strings.Builder
	if code := run([]string{"meta", "-tag", tag}, &out, &errOut); code == 0 || out.Len() != 0 {
		t.Errorf("%s: run meta: code %d, stdout %q", tag, code, out.String())
	}
}

// Spec: release / Tag before 1.0.0
func TestMetaBeforeOne(t *testing.T) {
	for _, tag := range []string{"v0.9.0", "v0.1.0-rc.1"} {
		refusedByMeta(t, tag, "1.0.0")
	}
}

// Spec: release / First release
func TestMetaFirstRelease(t *testing.T) {
	got := metaOutput(t, "v1.0.0")
	want := "version=1.0.0\nprerelease=false\nlatest=true\nimage_tags=" + image + ":1.0.0," + image + ":1.0," + image + ":latest\n"
	if got != want {
		t.Fatalf("got\n%s\nwant\n%s", got, want)
	}
}

// Spec: release / Dry-run build before 1.0.0
func TestBuildBeforeOne(t *testing.T) {
	skipUnderRace(t)
	out := filepath.Join(t.TempDir(), "dist")
	if err := build(buildOptions{Tag: "v0.0.0-ci.42", Out: out, Root: repoRoot, Targets: []target{hostTarget()}, Epoch: 1765497600}); err != nil {
		t.Fatalf("build: %v", err)
	}
	if _, err := os.Stat(filepath.Join(out, "SHA256SUMS")); err != nil {
		t.Fatalf("no checksums: %v", err)
	}
}

// Spec: release / Other pre-release forms
func TestMetaPreReleaseForm(t *testing.T) {
	for _, tag := range []string{"v1.0.0-rc1", "v1.0.0-rc.0", "v1.0.0-rc.01", "v1.0.0-RC.1", "v1.0.0-rc.1.2", "v1.0.0-nightly"} {
		refusedByMeta(t, tag, "-alpha.N", "-beta.N", "-rc.N")
	}
}

// Spec: release / Release candidate
func TestMetaReleaseCandidate(t *testing.T) {
	got := metaOutput(t, "v1.0.0-rc.1")
	want := "version=1.0.0-rc.1\nprerelease=true\nlatest=false\nimage_tags=" + image + ":1.0.0-rc.1\n"
	if got != want {
		t.Fatalf("got\n%s\nwant\n%s", got, want)
	}
}

// Spec: release / Alpha and beta
func TestMetaAlphaBeta(t *testing.T) {
	for _, tag := range []string{"v1.1.0-alpha.2", "v1.1.0-beta.10"} {
		if got := metaOutput(t, tag); !strings.Contains(got, "prerelease=true\n") {
			t.Errorf("%s: %q, want a pre-release", tag, got)
		}
	}
}
