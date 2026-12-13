package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// runNotes runs the notes command on dir and returns the notes and stdout.
func runNotes(t *testing.T, dir, tag string) (notes, stdout string) {
	t.Helper()
	out := filepath.Join(t.TempDir(), "notes.md")
	var so, se bytes.Buffer
	args := []string{"notes", "-tag", tag, "-image", "ghcr.io/example/idpify", "-repo", "example/idpify", "-dir", dir, "-out", out}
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
	notes, stdout := runNotes(t, t.TempDir(), "v1.0.1")
	for _, want := range []string{"docker pull ghcr.io/example/idpify:1.0.1", "go install github.com/example/idpify@v1.0.1"} {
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
