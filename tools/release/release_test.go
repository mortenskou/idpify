package main

import (
	"archive/tar"
	"archive/zip"
	"compress/gzip"
	"crypto/sha256"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"sort"
	"strings"
	"testing"
)

// repoRoot is the module root, two levels above this package.
const repoRoot = "../.."

// Spec: release / Invalid tag
func TestBuildInvalidTag(t *testing.T) {
	for _, tag := range []string{"1.2.3", "v1.2", "v1.2.3+build.5", "v01.2.3", "latest", "v1.2.3; rm -rf /"} {
		out := filepath.Join(t.TempDir(), "dist")
		err := build(buildOptions{Tag: tag, Out: out, Root: repoRoot})
		if err == nil || !strings.Contains(err.Error(), "vMAJOR.MINOR.PATCH") {
			t.Errorf("%q: err = %v, want the expected format named", tag, err)
		}
		if _, err := os.Stat(out); !os.IsNotExist(err) {
			t.Errorf("%q: output directory was created", tag)
		}
	}
}

// Spec: release / Output directory not empty
func TestBuildOutputNotEmpty(t *testing.T) {
	out := t.TempDir()
	keep := filepath.Join(out, "keep.txt")
	if err := os.WriteFile(keep, []byte("mine"), 0o644); err != nil {
		t.Fatal(err)
	}
	err := build(buildOptions{Tag: "v1.2.3", Out: out, Root: repoRoot, Targets: []target{hostTarget()}})
	if err == nil || !strings.Contains(err.Error(), "not empty") {
		t.Fatalf("err = %v, want refusal of a non-empty directory", err)
	}
	if b, _ := os.ReadFile(keep); string(b) != "mine" {
		t.Fatalf("existing file changed: %q", b)
	}
}

const image = "ghcr.io/mortenskou/idpify"

func metaOutput(t *testing.T, tag string, existing ...string) string {
	t.Helper()
	m, err := meta(tag, image, existing)
	if err != nil {
		t.Fatalf("meta %s: %v", tag, err)
	}
	return m.String()
}

// Spec: release / Stable release
func TestMetaStableRelease(t *testing.T) {
	got := metaOutput(t, "v1.2.0", "v1.1.0", "v1.2.0-rc.1")
	want := "version=1.2.0\nprerelease=false\nlatest=true\nimage_tags=" + image + ":1.2.0," + image + ":1.2," + image + ":latest\n"
	if got != want {
		t.Fatalf("got\n%s\nwant\n%s", got, want)
	}
}

// Spec: release / Pre-release
func TestMetaPreRelease(t *testing.T) {
	got := metaOutput(t, "v1.2.0-rc.1", "v1.1.0")
	want := "version=1.2.0-rc.1\nprerelease=true\nlatest=false\nimage_tags=" + image + ":1.2.0-rc.1\n"
	if got != want {
		t.Fatalf("got\n%s\nwant\n%s", got, want)
	}
}

// Spec: release / Patch to an older line
func TestMetaPatchToOlderLine(t *testing.T) {
	got := metaOutput(t, "v1.1.5", "v1.1.4", "v1.2.0")
	want := "version=1.1.5\nprerelease=false\nlatest=false\nimage_tags=" + image + ":1.1.5," + image + ":1.1\n"
	if got != want {
		t.Fatalf("got\n%s\nwant\n%s", got, want)
	}
}

// Spec: release / Invalid tag for image
func TestMetaInvalidTag(t *testing.T) {
	m, err := meta("v1.2", image, nil)
	if err == nil || !strings.Contains(err.Error(), "vMAJOR.MINOR.PATCH") {
		t.Fatalf("err = %v", err)
	}
	if s := m.String(); s != "" {
		t.Fatalf("printed %q", s)
	}
	var out, errOut strings.Builder
	if code := run([]string{"meta", "-tag", "v1.2"}, &out, &errOut); code == 0 || out.Len() != 0 {
		t.Fatalf("run: code %d, stdout %q", code, out.String())
	}
}

func TestMetaPrecedence(t *testing.T) {
	// A stable version outranks its own pre-releases; other tags are ignored.
	if !strings.Contains(metaOutput(t, "v1.10.0", "v1.9.0", "v1.10.0-rc.2", "nightly"), "latest=true") {
		t.Fatal("v1.10.0 should be latest above v1.9.0")
	}
	if !strings.Contains(metaOutput(t, "v1.2.0", "v1.2.0"), "latest=true") {
		t.Fatal("the tag itself in the existing list must not hide it")
	}
}

// testTargets keeps go test fast: the host (to run the binary) and
// windows/arm64 (the zip path).
func testTargets() []target {
	ts := []target{hostTarget()}
	if hostTarget() != (target{"windows", "arm64"}) {
		ts = append(ts, target{"windows", "arm64"})
	}
	return ts
}

// skipUnderRace skips the tests that cross-compile the server. This package
// has no concurrency for the race detector to check, and under -race the
// test process has crashed inside the Go runtime (rarely, not reproducibly)
// while go build ran. CI and CLAUDE.md run this package without -race too.
func skipUnderRace(t *testing.T) {
	t.Helper()
	if raceEnabled {
		t.Skip("builds binaries; run go test ./tools/release without -race")
	}
}

func buildInto(t *testing.T, out string) {
	t.Helper()
	skipUnderRace(t)
	err := build(buildOptions{Tag: "v1.2.3", Out: out, Root: repoRoot, Targets: testTargets(), Epoch: 1765497600})
	if err != nil {
		t.Fatalf("build: %v", err)
	}
}

// archiveFiles lists the names in a .tar.gz or .zip archive and extracts
// the one named want into dir.
func archiveFiles(t *testing.T, path, want, dir string) []string {
	t.Helper()
	var names []string
	extract := func(name string, r io.Reader) {
		names = append(names, name)
		if want != "" && name == want {
			b, err := io.ReadAll(r)
			if err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(dir, filepath.Base(name)), b, 0o755); err != nil {
				t.Fatal(err)
			}
		}
	}
	if strings.HasSuffix(path, ".zip") {
		zr, err := zip.OpenReader(path)
		if err != nil {
			t.Fatal(err)
		}
		defer zr.Close()
		for _, f := range zr.File {
			rc, err := f.Open()
			if err != nil {
				t.Fatal(err)
			}
			extract(f.Name, rc)
			rc.Close()
		}
		return names
	}
	f, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	gz, err := gzip.NewReader(f)
	if err != nil {
		t.Fatal(err)
	}
	tr := tar.NewReader(gz)
	for {
		h, err := tr.Next()
		if err == io.EOF {
			return names
		}
		if err != nil {
			t.Fatal(err)
		}
		extract(h.Name, tr)
	}
}

func archiveName(tg target) string {
	name := "idpify_1.2.3_" + tg.OS + "_" + tg.Arch
	if tg.OS == "windows" {
		return name + ".zip"
	}
	return name + ".tar.gz"
}

// Spec: release / Archives built
func TestBuildArchives(t *testing.T) {
	skipUnderRace(t)
	// The full plan is the six platforms.
	var plan []string
	for _, tg := range allTargets {
		plan = append(plan, archiveName(tg))
	}
	if want := "idpify_1.2.3_linux_amd64.tar.gz idpify_1.2.3_linux_arm64.tar.gz idpify_1.2.3_darwin_amd64.tar.gz idpify_1.2.3_darwin_arm64.tar.gz idpify_1.2.3_windows_amd64.zip idpify_1.2.3_windows_arm64.zip"; strings.Join(plan, " ") != want {
		t.Fatalf("plan %v", plan)
	}
	out := filepath.Join(t.TempDir(), "dist")
	buildInto(t, out)
	bin := t.TempDir()
	for _, tg := range testTargets() {
		dir := strings.TrimSuffix(strings.TrimSuffix(archiveName(tg), ".zip"), ".tar.gz")
		exe := "idpify"
		if tg.OS == "windows" {
			exe += ".exe"
		}
		want := ""
		if tg == hostTarget() {
			want = dir + "/" + exe
		}
		got := archiveFiles(t, filepath.Join(out, archiveName(tg)), want, bin)
		wantNames := []string{dir + "/" + exe, dir + "/LICENSE", dir + "/README.md", dir + "/CHANGELOG.md", dir + "/config.example.json"}
		for _, page := range docPages(t) {
			wantNames = append(wantNames, dir+"/docs/"+page)
		}
		if strings.Join(got, " ") != strings.Join(wantNames, " ") {
			t.Errorf("%s holds %v, want %v", archiveName(tg), got, wantNames)
		}
		if tg == hostTarget() {
			v, err := exec.Command(filepath.Join(bin, exe), "-version").Output()
			if err != nil || string(v) != "idpify 1.2.3\n" {
				t.Errorf("-version: %q, %v", v, err)
			}
		}
	}
}

// docPages lists the repository's documentation pages, sorted.
func docPages(t *testing.T) []string {
	t.Helper()
	paths, err := filepath.Glob(filepath.Join(repoRoot, "docs", "*.md"))
	if err != nil || len(paths) == 0 {
		t.Fatalf("no documentation pages: %v", err)
	}
	// The test API's OpenAPI description travels with the pages.
	paths = append(paths, filepath.Join(repoRoot, "docs", "test-api.openapi.json"))
	var pages []string
	for _, p := range paths {
		pages = append(pages, filepath.Base(p))
	}
	sort.Strings(pages)
	return pages
}

// Spec: release / Documentation packed
func TestBuildArchivesCarryDocs(t *testing.T) {
	out := filepath.Join(t.TempDir(), "dist")
	buildInto(t, out)
	pages := docPages(t)
	for _, tg := range testTargets() {
		dir := strings.TrimSuffix(strings.TrimSuffix(archiveName(tg), ".zip"), ".tar.gz")
		extracted := t.TempDir()
		names := archiveFiles(t, filepath.Join(out, archiveName(tg)), dir+"/README.md", extracted)
		packed := map[string]bool{}
		for _, n := range names {
			packed[n] = true
		}
		for _, page := range pages {
			if !packed[dir+"/docs/"+page] {
				t.Errorf("%s: docs/%s missing", archiveName(tg), page)
			}
		}
		if !packed[dir+"/CHANGELOG.md"] {
			t.Errorf("%s: CHANGELOG.md missing", archiveName(tg))
		}
		if !packed[dir+"/docs/test-api.openapi.json"] {
			t.Errorf("%s: docs/test-api.openapi.json missing", archiveName(tg))
		}
		readme, err := os.ReadFile(filepath.Join(extracted, "README.md"))
		if err != nil {
			t.Fatal(err)
		}
		links := regexp.MustCompile(`\]\((docs/[^)#\s]+)`).FindAllStringSubmatch(string(readme), -1)
		if len(links) == 0 {
			t.Errorf("%s: the README links no docs page", archiveName(tg))
		}
		for _, m := range links {
			if !packed[dir+"/"+m[1]] {
				t.Errorf("%s: the README links %s, which is not packed", archiveName(tg), m[1])
			}
		}
	}
}

// Spec: release / Documentation missing
func TestBuildWithoutDocs(t *testing.T) {
	root := t.TempDir()
	for _, name := range []string{"LICENSE", "README.md", "config.example.json"} {
		if err := os.WriteFile(filepath.Join(root, name), []byte("x\n"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	out := filepath.Join(t.TempDir(), "dist")
	err := build(buildOptions{Tag: "v1.2.3", Out: out, Root: root, Targets: []target{hostTarget()}})
	if err == nil || !strings.Contains(err.Error(), "docs") {
		t.Fatalf("err = %v, want the missing docs named", err)
	}
	if entries, _ := os.ReadDir(out); len(entries) != 0 {
		t.Fatalf("output directory holds %d entries", len(entries))
	}
}

// Spec: release / Checksums
func TestBuildChecksums(t *testing.T) {
	out := filepath.Join(t.TempDir(), "dist")
	buildInto(t, out)
	sums, err := os.ReadFile(filepath.Join(out, "SHA256SUMS"))
	if err != nil {
		t.Fatal(err)
	}
	var want strings.Builder
	var names []string
	for _, tg := range testTargets() {
		names = append(names, archiveName(tg))
	}
	sort.Strings(names)
	for _, n := range names {
		b, err := os.ReadFile(filepath.Join(out, n))
		if err != nil {
			t.Fatal(err)
		}
		fmt.Fprintf(&want, "%x  %s\n", sha256.Sum256(b), n)
	}
	if string(sums) != want.String() {
		t.Fatalf("SHA256SUMS\n%s\nwant\n%s", sums, want.String())
	}
}

// Spec: release / Rebuilt archives are identical
func TestBuildReproducible(t *testing.T) {
	a, b := filepath.Join(t.TempDir(), "a"), filepath.Join(t.TempDir(), "b")
	buildInto(t, a)
	buildInto(t, b)
	sa, _ := os.ReadFile(filepath.Join(a, "SHA256SUMS"))
	sb, _ := os.ReadFile(filepath.Join(b, "SHA256SUMS"))
	if len(sa) == 0 || string(sa) != string(sb) {
		t.Fatalf("checksums differ:\n%s\n%s", sa, sb)
	}
}

// hostTarget is the platform the tests run on, the one build target whose
// binary they can run.
func hostTarget() target { return target{runtime.GOOS, runtime.GOARCH} }
