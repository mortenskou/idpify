package main

import (
	"os"
	"strings"
	"testing"
)

// versioningStatements are the statements the versioning page must make,
// each with the phrases (case-insensitive) that show it is there.
var versioningStatements = []struct {
	name    string
	phrases []string
}{
	{"semantic versioning from 1.0.0", []string{"semantic versioning", "1.0.0"}},
	{"major, minor and patch", []string{"major", "minor", "patch"}},
	{"breaking: configuration keys, meaning and defaults", []string{"configuration key", "default"}},
	{"breaking: flags and environment variables", []string{"flag", "environment variable"}},
	{"breaking: endpoints, parameters and answers", []string{"endpoint", "parameter", "answer"}},
	{"breaking: the test API", []string{"test api"}},
	{"breaking: fault and profile names", []string{"fault", "profile"}},
	{"breaking: image and archive names", []string{"image tag", "archive name"}},
	{"breaking: stored data and sessions files", []string{"data file", "sessions file"}},
	{"not breaking: additions, messages, fixes", []string{"addition", "clearer message", "standard", "emulat", "security fix"}},
	{"release notes call out fixes tests may notice", []string{"release notes"}},
	{"deprecation", []string{"deprecated", "major release"}},
	{"pre-release forms", []string{"-alpha.N", "-beta.N", "-rc.N"}},
	{"published tags are never moved", []string{"never moved"}},
}

// versioningMissing returns the statements the versioning page text lacks.
func versioningMissing(page string) []string {
	lower := strings.ToLower(page)
	var missing []string
	for _, s := range versioningStatements {
		for _, p := range s.phrases {
			if !strings.Contains(lower, strings.ToLower(p)) {
				missing = append(missing, s.name)
				break
			}
		}
	}
	return missing
}

// readmeLinksVersioning reports whether the README links the versioning page.
func readmeLinksVersioning(readme string) bool {
	return strings.Contains(readme, "](docs/versioning.md")
}

// Spec: release / Policy page complete
// Spec: release / Kinds of breaking change listed
// Spec: release / Kinds of non-breaking change listed
func TestVersioningPolicy(t *testing.T) {
	page, err := os.ReadFile("docs/versioning.md")
	if err != nil {
		t.Fatalf("the versioning page: %v", err)
	}
	if missing := versioningMissing(string(page)); len(missing) > 0 {
		t.Errorf("docs/versioning.md does not state: %s", strings.Join(missing, "; "))
	}
	readme, err := os.ReadFile("README.md")
	if err != nil {
		t.Fatal(err)
	}
	if !readmeLinksVersioning(string(readme)) {
		t.Error("README.md does not link docs/versioning.md")
	}
}

// Spec: release / Statement missing
// Spec: release / Deprecation rule missing
func TestVersioningPolicyStatementMissing(t *testing.T) {
	page, err := os.ReadFile("docs/versioning.md")
	if err != nil {
		t.Fatalf("the versioning page: %v", err)
	}
	for _, c := range []struct{ phrase, want string }{
		{"never moved", "published tags are never moved"},
		{"deprecated", "deprecation"},
	} {
		cut := strings.ReplaceAll(strings.ToLower(string(page)), c.phrase, "")
		missing := versioningMissing(cut)
		if len(missing) != 1 || missing[0] != c.want {
			t.Errorf("without %q: missing %v, want [%s]", c.phrase, missing, c.want)
		}
	}
}

// Spec: release / Page not linked
func TestVersioningPolicyNotLinked(t *testing.T) {
	readme, err := os.ReadFile("README.md")
	if err != nil {
		t.Fatal(err)
	}
	cut := strings.ReplaceAll(string(readme), "](docs/versioning.md", "](docs/elsewhere.md")
	if readmeLinksVersioning(cut) {
		t.Error("a README without the link was accepted")
	}
}
