package main

import (
	"fmt"
	"os"
	"strings"
	"testing"
)

const sha = "0123456789abcdef0123456789abcdef01234567"

func hasProblem(problems []string, parts ...string) bool {
	for _, p := range problems {
		ok := true
		for _, part := range parts {
			ok = ok && strings.Contains(p, part)
		}
		if ok {
			return true
		}
	}
	return false
}

// Spec: release / Workflows conform
func TestWorkflowsConform(t *testing.T) {
	if problems := checkWorkflowDir(".github/workflows"); len(problems) != 0 {
		t.Fatalf("workflow problems:\n%s", strings.Join(problems, "\n"))
	}
}

// Spec: release / Unpinned or third-party action
func TestWorkflowUnpinnedAction(t *testing.T) {
	yml := `name: CI
on: [push]
permissions:
  contents: read
jobs:
  test:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v5
      - uses: docker/login-action@` + sha + `
      - uses: actions/setup-go@` + sha + ` # v6.0.0
`
	problems := checkWorkflow("ci.yml", yml)
	if !hasProblem(problems, "ci.yml:9", "actions/checkout@v5") || !hasProblem(problems, "ci.yml:10", "docker/login-action") || len(problems) != 2 {
		t.Fatalf("problems: %q", problems)
	}
}

// Spec: release / Broad permissions
func TestWorkflowBroadPermissions(t *testing.T) {
	top := `on: [push]
permissions:
  contents: write
jobs:
  test:
    runs-on: ubuntu-latest
`
	if p := checkWorkflow("ci.yml", top); !hasProblem(p, "ci.yml:3", "contents: write", "top level") {
		t.Fatalf("top level: %q", p)
	}
	job := `on: [push]
permissions:
  contents: read
jobs:
  test:
    runs-on: ubuntu-latest
    permissions:
      packages: write
`
	if p := checkWorkflow("ci.yml", job); !hasProblem(p, "ci.yml:8", "packages: write", "job test") {
		t.Fatalf("job: %q", p)
	}
}

// Spec: release / Publishing without checks
func TestWorkflowPublishingWithoutChecks(t *testing.T) {
	yml := `on:
  push:
    tags: ['v*.*.*']
permissions:
  contents: read
jobs:
  checks:
    uses: ./.github/workflows/ci.yml
  image:
    runs-on: ubuntu-latest
    permissions:
      contents: read
      packages: write
  release:
    needs: [checks, image]
    runs-on: ubuntu-latest
    permissions:
      contents: write
`
	p := checkWorkflow("release.yml", yml)
	if !hasProblem(p, "job image", "checks") || hasProblem(p, "job release") {
		t.Fatalf("problems: %q", p)
	}
}

func TestWorkflowUnsupportedYAML(t *testing.T) {
	for _, yml := range []string{
		"on: [push]\npermissions: {contents: write}\njobs: {}\n",
		"on: [push]\npermissions: &p\n  contents: read\njobs:\n  a:\n    permissions: *p\n",
		"on:\n  pull_request_target:\npermissions:\n  contents: read\njobs:\n",
	} {
		if p := checkWorkflow("ci.yml", yml); len(p) == 0 {
			t.Errorf("no problem for:\n%s", yml)
		}
	}
	// Text inside a run block is not structure.
	ok := "on: [push]\npermissions:\n  contents: read\njobs:\n  a:\n    runs-on: ubuntu-latest\n    steps:\n      - run: |\n          echo 'uses: docker/x@v1'\n          echo \"${{ github.ref }}\"\n"
	if p := checkWorkflow("ci.yml", ok); len(p) != 0 {
		t.Errorf("problems for a run block: %q", p)
	}
}

// ciStep returns the text of the step called name in ci.yml's job, or "".
func ciStep(t *testing.T, job, name string) string {
	t.Helper()
	return workflowStep(t, "ci.yml", job, name)
}

// workflowStep returns the text of the step called name in the job of a
// workflow file under .github/workflows, or "".
func workflowStep(t *testing.T, file, job, name string) string {
	t.Helper()
	b, err := os.ReadFile(".github/workflows/" + file)
	if err != nil {
		t.Fatal(err)
	}
	var in bool
	var steps []string
	for _, l := range strings.Split(string(b), "\n") {
		switch {
		case strings.HasPrefix(l, "  ") && !strings.HasPrefix(l, "   ") && strings.HasSuffix(l, ":"):
			in = l == "  "+job+":"
		case in && strings.HasPrefix(l, "      - "):
			steps = append(steps, l)
		case in && len(steps) > 0:
			steps[len(steps)-1] += "\n" + l
		}
	}
	for _, s := range steps {
		if strings.HasPrefix(s, "      - name: "+name+"\n") {
			return s
		}
	}
	return ""
}

// The release step takes its notes from the release tool, which uses a
// hand-written notes file when the tag has one, and asks GitHub for the
// generated list of pull requests only when the tool says so.
func TestReleaseNotesStep(t *testing.T) {
	t.Parallel()
	s := workflowStep(t, "release.yml", "release", "Create the GitHub release")
	if s == "" {
		t.Fatal("release.yml: no step \"Create the GitHub release\" in the release job")
	}
	for _, want := range []string{"go run ./tools/release notes", "-dir .github/release-notes", "generate=true", "--generate-notes", "--notes-file"} {
		if !strings.Contains(s, want) {
			t.Errorf("step lacks %q:\n%s", want, s)
		}
	}
	for _, l := range strings.Split(s, "\n") {
		if strings.Contains(l, "gh release create") && strings.Contains(l, "--generate-notes") {
			t.Errorf("gh release create always asks for the generated list: %s", strings.TrimSpace(l))
		}
	}
}

// With immutable releases a published release cannot change, so the release
// step publishes only a checked draft: it removes drafts of the tag that a
// failed run left, creates a draft, compares the draft's uploaded assets with
// the built files, and then publishes that draft by its ID.
func TestReleaseDraftFirst(t *testing.T) {
	t.Parallel()
	s := workflowStep(t, "release.yml", "release", "Create the GitHub release")
	if s == "" {
		t.Fatal("release.yml: no step \"Create the GitHub release\" in the release job")
	}
	order := []string{
		"-X DELETE",                     // drafts of this tag from a failed run
		"gh release create",             // the new draft
		`state == "uploaded"`,           // only finished uploads count
		"go run ./tools/release assets", // compared with dist
		"draft=false",                   // published only after the check
	}
	at := 0
	for _, want := range order {
		i := strings.Index(s[at:], want)
		if i < 0 {
			t.Fatalf("step lacks %q after %q:\n%s", want, s[:at], s)
		}
		at += i + len(want)
	}
	for _, l := range strings.Split(s, "\n") {
		if strings.Contains(l, "gh release create") && (!strings.Contains(l, "--draft") || strings.Contains(l, "--latest")) {
			t.Errorf("gh release create must make a draft and leave latest to the publish: %s", strings.TrimSpace(l))
		}
	}
	if !strings.Contains(s, "make_latest") {
		t.Errorf("the publish does not set make_latest:\n%s", s)
	}
}

// The image is checked by running it in CI's package job, so these check
// that the job has those steps.
func TestImageSteps(t *testing.T) {
	t.Parallel()
	// Spec: operation / Image with the variable
	t.Run("variable", func(t *testing.T) {
		s := ciStep(t, "package", "Image with IDPIFY_CONFIG")
		for _, want := range []string{"docker run", "IDPIFY_CONFIG", "/healthz", "idpify:ci"} {
			if !strings.Contains(s, want) {
				t.Errorf("step lacks %q:\n%s", want, s)
			}
		}
		if strings.Contains(s, " -v ") || strings.Contains(s, "--volume") {
			t.Errorf("step mounts a volume:\n%s", s)
		}
	})
	// Spec: operation / Image with a mounted file and the variable plus a flag
	t.Run("mounted file", func(t *testing.T) {
		s := ciStep(t, "package", "Image with a mounted file")
		for _, want := range []string{"docker run", " -v ", ":/idp", "/healthz", "IDPIFY_CONFIG", "-config /idp/config.json", "idpify:ci"} {
			if !strings.Contains(s, want) {
				t.Errorf("step lacks %q:\n%s", want, s)
			}
		}
	})
}

// unpinnedImages lists the FROM lines of a Dockerfile whose image is not
// pinned by digest (image:tag@sha256:<64 hex>), so a moved tag cannot
// change what the release is built with. scratch is no image, and a stage
// named earlier is pinned where it is defined. Dependabot's docker
// ecosystem updates the tag and the digest together.
func unpinnedImages(dockerfile string) []string {
	var problems []string
	stages := map[string]bool{}
	for i, line := range strings.Split(dockerfile, "\n") {
		f := strings.Fields(line)
		if len(f) == 0 || !strings.EqualFold(f[0], "FROM") {
			continue
		}
		f = f[1:]
		for len(f) > 0 && strings.HasPrefix(f[0], "--") {
			f = f[1:]
		}
		if len(f) == 0 {
			problems = append(problems, fmt.Sprintf("line %d: FROM without an image", i+1))
			continue
		}
		image := f[0]
		if len(f) >= 3 && strings.EqualFold(f[1], "AS") {
			stages[strings.ToLower(f[2])] = true
		}
		if image == "scratch" || stages[strings.ToLower(image)] && !strings.Contains(image, ":") {
			continue
		}
		_, digest, ok := strings.Cut(image, "@sha256:")
		if !ok || len(digest) != 64 || strings.Trim(digest, "0123456789abcdef") != "" || !strings.Contains(strings.Split(image, "@")[0], ":") {
			problems = append(problems, fmt.Sprintf("line %d: %s is not pinned as image:tag@sha256:<digest>", i+1, image))
		}
	}
	return problems
}

func TestUnpinnedImages(t *testing.T) {
	t.Parallel()
	digest := strings.Repeat("ab", 32)
	for _, c := range []struct {
		name, file string
		want       int
	}{
		{"pinned", "FROM --platform=$BUILDPLATFORM golang:1.27-alpine@sha256:" + digest + " AS build\nFROM scratch\nCOPY --from=build /x /x", 0},
		{"earlier stage", "FROM golang:1.27-alpine@sha256:" + digest + " AS build\nFROM build AS test", 0},
		{"tag only", "FROM --platform=$BUILDPLATFORM golang:1.27-alpine AS build", 1},
		{"digest without tag", "FROM golang@sha256:" + digest, 1},
		{"short digest", "FROM golang:1.27-alpine@sha256:abc", 1},
		{"latest", "from alpine", 1},
	} {
		if got := unpinnedImages(c.file); len(got) != c.want {
			t.Errorf("%s: %v, want %d problems", c.name, got, c.want)
		}
	}
}

// The release image is compiled in its build stage's base image, so that
// image is pinned by digest, like the actions and the examples' images.
func TestDockerfileImagesPinned(t *testing.T) {
	t.Parallel()
	b, err := os.ReadFile("Dockerfile")
	if err != nil {
		t.Fatal(err)
	}
	problems := unpinnedImages(string(b))
	if len(problems) > 0 {
		t.Errorf("the Dockerfile's base image is not pinned by digest: %s", strings.Join(problems, "; "))
	}
}

// Spec: release / Release build with a cache
func TestWorkflowReleaseCache(t *testing.T) {
	yml := `on:
  push:
    tags: ['v*.*.*']
permissions:
  contents: read
jobs:
  release:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/setup-go@` + sha + ` # v7.1.0
        with:
          go-version-file: go.mod
      - uses: actions/setup-go@` + sha + ` # v7.1.0
        with:
          go-version-file: go.mod
          cache: false
`
	p := checkWorkflow("release.yml", yml)
	if !hasProblem(p, "release.yml:10", "cache: false") || hasProblem(p, "release.yml:13") {
		t.Fatalf("problems: %q", p)
	}
	// CI may keep its cache: nothing it builds is published.
	if p := checkWorkflow("ci.yml", yml); hasProblem(p, "cache") {
		t.Fatalf("ci.yml: %q", p)
	}
}

// Spec: release / OpenSpec CLI checked by its hash
func TestOpenSpecPinned(t *testing.T) {
	t.Parallel()
	s := ciStep(t, "openspec", "Install the OpenSpec CLI")
	for _, want := range []string{"https://github.com/Fission-AI/OpenSpec/releases/download/v", "sha256sum -c"} {
		if !strings.Contains(s, want) {
			t.Errorf("install step lacks %q:\n%s", want, s)
		}
	}
	b, err := os.ReadFile(".github/workflows/ci.yml")
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(b), "npx ") {
		t.Error("ci.yml runs a package through npx, which resolves its dependencies afresh on each run")
	}
}
