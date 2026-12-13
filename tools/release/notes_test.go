package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// runNotes runs the notes command on dir and returns the notes and stdout.
func runNotes(t *testing.T, dir, tag string, extra ...string) (notes, stdout string) {
	t.Helper()
	out := filepath.Join(t.TempDir(), "notes.md")
	var so, se bytes.Buffer
	args := append([]string{"notes", "-tag", tag, "-image", "ghcr.io/example/idpify", "-repo", "example/idpify", "-dir", dir, "-out", out}, extra...)
	if code := run(args, &so, &se); code != 0 {
		t.Fatalf("notes %s: exit %d: %s", tag, code, se.String())
	}
	b, err := os.ReadFile(out)
	if err != nil {
		t.Fatal(err)
	}
	return string(b), so.String()
}

// Spec: release / Release with a notes file
func TestNotesHandWritten(t *testing.T) {
	dir := t.TempDir()
	text := "IdPify 1.0.0 is the first stable release."
	if err := os.WriteFile(filepath.Join(dir, "v1.0.0.md"), []byte(text+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	notes, stdout := runNotes(t, dir, "v1.0.0")
	if !strings.HasPrefix(notes, text) {
		t.Errorf("notes do not start with the file's text:\n%s", notes)
	}
	for _, want := range []string{"docker pull ghcr.io/example/idpify:1.0.0", "go install github.com/example/idpify@v1.0.0"} {
		if !strings.Contains(notes, want) {
			t.Errorf("notes lack %q:\n%s", want, notes)
		}
	}
	if strings.TrimSpace(stdout) != "generate=false" {
		t.Errorf("stdout %q, want generate=false", stdout)
	}
}

// Spec: release / Release without a notes file
func TestNotesGenerated(t *testing.T) {
	changelog := writeChangelog(t, testChangelog)
	notes, stdout := runNotes(t, t.TempDir(), "v1.0.2-rc.1", "-changelog", changelog)
	for _, want := range []string{"docker pull ghcr.io/example/idpify:1.0.2-rc.1", "go install github.com/example/idpify@v1.0.2-rc.1"} {
		if !strings.Contains(notes, want) {
			t.Errorf("notes lack %q:\n%s", want, notes)
		}
	}
	if strings.TrimSpace(stdout) != "generate=true" {
		t.Errorf("stdout %q, want generate=true", stdout)
	}
}

// writeNotesFiles writes name → text into a new directory.
func writeNotesFiles(t *testing.T, files map[string]string) string {
	t.Helper()
	dir := t.TempDir()
	for name, text := range files {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(text), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	return dir
}

// problemNaming reports whether one of problems contains every part.
func problemNaming(problems []string, parts ...string) bool {
	for _, p := range problems {
		all := true
		for _, part := range parts {
			all = all && strings.Contains(p, part)
		}
		if all {
			return true
		}
	}
	return false
}

// Spec: release / Notes file the workflow cannot publish
func TestNotesFilesUnpublishable(t *testing.T) {
	dir := writeNotesFiles(t, map[string]string{
		"v0.9.0.md": "Before 1.0.0.",
		"notes.md":  "No tag.",
		"v1.2.0.md": " \n\t\n",
		"v1.3.0.md": "Fine, with an [absolute link](https://idpify.net/docs/).",
	})
	problems := checkNotesDir(dir)
	for _, name := range []string{"v0.9.0.md", "notes.md", "v1.2.0.md"} {
		if !problemNaming(problems, name) {
			t.Errorf("no problem names %s: %q", name, problems)
		}
	}
	if problemNaming(problems, "v1.3.0.md") || len(problems) != 3 {
		t.Errorf("want exactly the three bad files, got %q", problems)
	}
}

// Spec: release / Notes file with a relative link
func TestNotesFileRelativeLink(t *testing.T) {
	dir := writeNotesFiles(t, map[string]string{
		"v1.1.0.md": "See [versions](docs/versioning.md), ![logo](logo.png) and [below](#install).\n" +
			"Fine: [site](https://idpify.net) and [mail](mailto:x@example.test).",
	})
	problems := checkNotesDir(dir)
	for _, link := range []string{"docs/versioning.md", "logo.png", "#install"} {
		if !problemNaming(problems, "v1.1.0.md", link) {
			t.Errorf("no problem names v1.1.0.md and %s: %q", link, problems)
		}
	}
	if problemNaming(problems, "https://idpify.net") || problemNaming(problems, "mailto:") {
		t.Errorf("an absolute link was refused: %q", problems)
	}
}

// The repository's own notes files pass the check.
func TestNotesFilesInRepository(t *testing.T) {
	if problems := checkNotesDir(filepath.Join("..", "..", ".github", "release-notes")); len(problems) > 0 {
		t.Errorf(".github/release-notes: %s", strings.Join(problems, "; "))
	}
}

const testChangelog = `# Changelog

Intro.

## [Unreleased]

Nothing yet.

## [1.1.0] - 2026-12-14

Outages.

### Added

- More.

## [1.0.1] - 2026-12-12

Windows.
`

func writeChangelog(t *testing.T, text string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "CHANGELOG.md")
	if err := os.WriteFile(p, []byte(text), 0o644); err != nil {
		t.Fatal(err)
	}
	return p
}

// Spec: release / Release from the changelog
func TestNotesFromChangelog(t *testing.T) {
	notes, stdout := runNotes(t, t.TempDir(), "v1.1.0", "-changelog", writeChangelog(t, testChangelog))
	if !strings.HasPrefix(notes, "Outages.\n\n### Added\n\n- More.\n\n## Install") {
		t.Errorf("notes:\n%s", notes)
	}
	if strings.Contains(notes, "## [1.1.0]") || strings.Contains(notes, "Windows.") {
		t.Errorf("notes hold the heading or another section:\n%s", notes)
	}
	if !strings.Contains(notes, "docker pull ghcr.io/example/idpify:1.1.0") {
		t.Errorf("no install lines:\n%s", notes)
	}
	if strings.TrimSpace(stdout) != "generate=false" {
		t.Errorf("stdout %q, want generate=false", stdout)
	}
	// A notes file still wins.
	dir := t.TempDir()
	os.WriteFile(filepath.Join(dir, "v1.1.0.md"), []byte("Hand-written.\n"), 0o644)
	if notes, _ := runNotes(t, dir, "v1.1.0", "-changelog", writeChangelog(t, testChangelog)); !strings.HasPrefix(notes, "Hand-written.") {
		t.Errorf("notes file did not win:\n%s", notes)
	}
}

// Spec: release / Changelog problems
func TestChangelogProblems(t *testing.T) {
	bad := writeChangelog(t, `# Changelog

## [1.0.0] - 2026-12-01

See [faults](docs/faults.md).

## [1.1.0] - 2026-12-14

## [1.0.1] - 2026-13-01

## Version 2
`)
	got := strings.Join(checkChangelog(bad, t.TempDir()), "\n")
	for _, want := range []string{"1.1.0", "2026-13-01", "## Version 2", "docs/faults.md"} {
		if !strings.Contains(got, want) {
			t.Errorf("problems lack %q:\n%s", want, got)
		}
	}
	if p := checkChangelog(writeChangelog(t, testChangelog), t.TempDir()); len(p) > 0 {
		t.Errorf("good changelog: %v", p)
	}
	dup := writeChangelog(t, "# Changelog\n\n## [1.0.0] - 2026-12-01\n\n## [1.0.0] - 2026-12-01\n")
	if p := strings.Join(checkChangelog(dup, t.TempDir()), "\n"); !strings.Contains(p, "1.0.0") {
		t.Errorf("duplicate not refused: %q", p)
	}
	late := writeChangelog(t, "# Changelog\n\n## [1.0.0] - 2026-12-01\n\n## [Unreleased]\n")
	if p := checkChangelog(late, t.TempDir()); len(p) == 0 {
		t.Errorf("Unreleased below a version not refused")
	}
}

// Spec: release / Notes file without a changelog section
func TestChangelogNotesWithoutSection(t *testing.T) {
	dir := writeNotesFiles(t, map[string]string{"v1.2.0.md": "Text.\n", "v1.1.0.md": "Text.\n", "v1.3.0-rc.1.md": "Text.\n"})
	p := checkChangelog(writeChangelog(t, testChangelog), dir)
	if len(p) != 1 || !strings.Contains(p[0], "v1.2.0.md") {
		t.Errorf("problems %v, want only v1.2.0.md named", p)
	}
}

// Spec: release / No changelog
func TestChangelogMissing(t *testing.T) {
	p := checkChangelog(filepath.Join(t.TempDir(), "CHANGELOG.md"), t.TempDir())
	if len(p) != 1 || !strings.Contains(p[0], "CHANGELOG.md") {
		t.Errorf("problems %v", p)
	}
}

// Spec: release / The repository's changelog
func TestChangelogInRepository(t *testing.T) {
	if p := checkChangelog(filepath.Join("..", "..", "CHANGELOG.md"), filepath.Join("..", "..", ".github", "release-notes")); len(p) > 0 {
		t.Errorf("CHANGELOG.md: %s", strings.Join(p, "; "))
	}
}
