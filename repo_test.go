package main

import (
	"fmt"
	"go/parser"
	"go/token"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"testing"
	"unicode"
)

const modulePath = "github.com/mortenskou/idpify"

// goModPath returns the module path declared in a go.mod text.
func goModPath(text string) string {
	for _, line := range strings.Split(text, "\n") {
		f := strings.Fields(line)
		if len(f) >= 2 && f[0] == "module" {
			return strings.Trim(f[1], `"`)
		}
	}
	return ""
}

// Spec: release / Module path
func TestModulePath(t *testing.T) {
	b, err := os.ReadFile("go.mod")
	if err != nil {
		t.Fatal(err)
	}
	if got := goModPath(string(b)); got != modulePath {
		t.Fatalf("module path %q, want %q", got, modulePath)
	}
	if testing.Short() {
		return
	}
	dir := t.TempDir()
	cmd := exec.Command("go", "build", "-o", dir+string(filepath.Separator), modulePath)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("go build %s: %v\n%s", modulePath, err, out)
	}
	name := "idpify"
	if runtime.GOOS == "windows" {
		name += ".exe"
	}
	if _, err := os.Stat(filepath.Join(dir, name)); err != nil {
		t.Fatalf("binary %s not built: %v", name, err)
	}
}

// Spec: release / Old import path
func TestNoOldImportPath(t *testing.T) {
	fset := token.NewFileSet()
	err := filepath.WalkDir(".", func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() && path != "." && strings.HasPrefix(d.Name(), ".") {
			return filepath.SkipDir
		}
		if d.IsDir() || !strings.HasSuffix(path, ".go") {
			return nil
		}
		f, err := parser.ParseFile(fset, path, nil, parser.ImportsOnly)
		if err != nil {
			return err
		}
		for _, imp := range f.Imports {
			p, _ := strconv.Unquote(imp.Path.Value)
			if p == "idpify" || strings.HasPrefix(p, "idpify/") {
				t.Errorf("%s imports %q", path, p)
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}

// Spec: release / Standard library only
func TestNoRequiredModules(t *testing.T) {
	b, err := os.ReadFile("go.mod")
	if err != nil {
		t.Fatal(err)
	}
	if req := requiredModules(string(b)); len(req) != 0 {
		t.Fatalf("go.mod requires third-party modules: %v", req)
	}
}

// Spec: release / Required module reported
func TestRequiredModulesReported(t *testing.T) {
	mod := "module example.com/m\n\ngo 1.27\n\nrequire example.com/x v1.0.0 // indirect\n\nrequire (\n\t// a comment\n\texample.com/y v0.2.0\n)\n"
	got := requiredModules(mod)
	if strings.Join(got, ",") != "example.com/x,example.com/y" {
		t.Fatalf("got %v", got)
	}
}

// requiredModules returns the module paths a go.mod text requires, from
// single-line require directives and require blocks.
func requiredModules(text string) []string {
	var out []string
	block := false
	for _, line := range strings.Split(text, "\n") {
		if i := strings.Index(line, "//"); i >= 0 {
			line = line[:i]
		}
		f := strings.Fields(line)
		switch {
		case len(f) == 0:
		case block && f[0] == ")":
			block = false
		case block:
			out = append(out, strings.Trim(f[0], `"`))
		case f[0] == "require" && len(f) >= 2 && f[1] == "(":
			block = true
		case f[0] == "require" && len(f) >= 2:
			out = append(out, strings.Trim(f[1], `"`))
		}
	}
	return out
}

// Spec: release / Release files present
func TestReleaseFilesPresent(t *testing.T) {
	if missing := checkRelease("."); len(missing) != 0 {
		t.Fatalf("missing release items: %v", missing)
	}
}

// Spec: release / Missing items reported
func TestReleaseMissingItemsReported(t *testing.T) {
	dir := t.TempDir()
	write := func(name, text string) {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(text), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	write("LICENSE", "Apache License\nVersion 2.0\n\nCopyright (c) 2026 Morten Skou\n")
	write("README.md", "# IdPify\n\nA test IdP.\n\n## Installation\n\n> [!WARNING]\n> Not for production.\n")
	got := strings.Join(checkRelease(dir), ",")
	if got != "license,security policy,README warning" {
		t.Fatalf("got %q", got)
	}
}

// checkRelease returns the release items missing from the repository in dir:
// the MIT license, the security policy and the README's production warning.
// The text checks are loose on purpose: they guard against removal, not
// wording.
func checkRelease(dir string) []string {
	read := func(name string) string {
		b, _ := os.ReadFile(filepath.Join(dir, name))
		return string(b)
	}
	var missing []string
	lic := read("LICENSE")
	if !strings.HasPrefix(lic, "MIT License") || !strings.Contains(lic, "Copyright (c) 2026 Morten Skou") {
		missing = append(missing, "license")
	}
	sec := read("SECURITY.md")
	if !strings.Contains(sec, "security/advisories/new") || !strings.Contains(strings.ToLower(sec), "\n## out of scope") {
		missing = append(missing, "security policy")
	}
	// The first non-empty line after the title must open a warning block that
	// says "not for production".
	lines := strings.Split(read("README.md"), "\n")
	ok := false
	for i, l := range lines {
		if !strings.HasPrefix(l, "# ") {
			continue
		}
		var quote []string
		for _, n := range lines[i+1:] {
			if strings.TrimSpace(n) == "" && len(quote) == 0 {
				continue
			}
			if !strings.HasPrefix(n, ">") {
				break
			}
			quote = append(quote, n)
		}
		ok = strings.Contains(strings.ToLower(strings.Join(quote, " ")), "not for production")
		break
	}
	if !ok {
		missing = append(missing, "README warning")
	}
	return missing
}

// The store's lower hash cost is for tests only: no program code may
// switch it on.
func TestFastHashesOnlyInTests(t *testing.T) {
	err := filepath.WalkDir(".", func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() && path != "." && strings.HasPrefix(d.Name(), ".") {
			return filepath.SkipDir
		}
		if d.IsDir() || !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
			return nil
		}
		b, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		if strings.Contains(string(b), "FastHashesForTests(") && !strings.Contains(string(b), "func FastHashesForTests(") {
			t.Errorf("%s calls store.FastHashesForTests outside a test", path)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}

// Spec: release / Links resolve (distribution)
func TestDocLinksResolve(t *testing.T) {
	if p := checkDocLinks("."); len(p) != 0 {
		t.Fatalf("documentation links:\n%s", strings.Join(p, "\n"))
	}
}

// Spec: release / Broken link or anchor
func TestDocLinksBroken(t *testing.T) {
	dir := t.TempDir()
	write := func(name, text string) {
		path := filepath.Join(dir, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(text), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	write("README.md", "# T\n\n## Repeated\n\n## Repeated\n\nSee [a](docs/a.md#section-two-ok), [r](#repeated-1), [x](examples/x/) and [missing](docs/missing.md).\n\n```sh\n[x](docs/nope.md)\n```\n\nand `[y](docs/nope2.md)`.\n")
	write("docs/a.md", "# A\n\n## Section `two`: OK?\n\nBack to [readme](../README.md#no-such-heading) and [ex](../examples/x/README.md#x).\n")
	write("examples/x/README.md", "# X\n\n[up](../../docs/a.md#section-two-ok) [site](https://example.com/#nothing)\n")
	write("SECURITY.md", "# Security\n\n[home](README.md#t)\n")
	p := checkDocLinks(dir)
	got := strings.Join(p, "\n")
	if len(p) != 2 || !strings.Contains(got, "README.md: docs/missing.md") ||
		!strings.Contains(got, "docs/a.md: ../README.md#no-such-heading") {
		t.Fatalf("problems:\n%s", got)
	}
}

// checkDocLinks returns the broken relative links and anchors in the
// documentation under root.
func checkDocLinks(root string) []string {
	files := []string{"README.md", "SECURITY.md"}
	pages, _ := filepath.Glob(filepath.Join(root, "docs", "*.md"))
	for _, p := range pages {
		rel, _ := filepath.Rel(root, p)
		files = append(files, filepath.ToSlash(rel))
	}
	filepath.WalkDir(filepath.Join(root, "examples"), func(path string, d fs.DirEntry, err error) error {
		if err == nil && !d.IsDir() && d.Name() == "README.md" {
			rel, _ := filepath.Rel(root, path)
			files = append(files, filepath.ToSlash(rel))
		}
		return nil
	})
	anchors := map[string]map[string]bool{} // by path on disk
	anchorsOf := func(path string) map[string]bool {
		if a, ok := anchors[path]; ok {
			return a
		}
		b, _ := os.ReadFile(path)
		a := map[string]bool{}
		seen := map[string]int{}
		for _, l := range markdownProse(string(b)) {
			if h, ok := markdownHeading(l); ok {
				slug := headingAnchor(h)
				if n := seen[slug]; n > 0 {
					a[slug+"-"+strconv.Itoa(n)] = true
				} else {
					a[slug] = true
				}
				seen[slug]++
			}
		}
		anchors[path] = a
		return a
	}
	var problems []string
	for _, name := range files {
		path := filepath.Join(root, filepath.FromSlash(name))
		b, err := os.ReadFile(path)
		if err != nil {
			continue // SECURITY.md is checked by the release-files test
		}
		for _, l := range markdownProse(string(b)) {
			l = inlineCodeRE.ReplaceAllString(l, "")
			for _, m := range mdLinkRE.FindAllStringSubmatch(l, -1) {
				link := m[1]
				if strings.Contains(link, "://") || strings.HasPrefix(link, "mailto:") {
					continue
				}
				target, frag, _ := strings.Cut(link, "#")
				tpath := path
				if target != "" {
					tpath = filepath.Join(filepath.Dir(path), filepath.FromSlash(target))
				}
				fi, err := os.Stat(tpath)
				if err != nil {
					problems = append(problems, fmt.Sprintf("%s: %s: no such file", name, link))
					continue
				}
				if frag != "" && !fi.IsDir() && strings.HasSuffix(tpath, ".md") && !anchorsOf(tpath)[frag] {
					problems = append(problems, fmt.Sprintf("%s: %s: no heading with that anchor", name, link))
				}
			}
		}
	}
	return problems
}

var (
	// An inline link's target, with an optional title.
	mdLinkRE = regexp.MustCompile(`\]\(([^)\s]+)(?:\s+"[^"]*")?\)`)
	// An inline code span.
	inlineCodeRE = regexp.MustCompile("`+[^`]*`+")
	// A link in a heading: its text counts for the anchor.
	headingLinkRE = regexp.MustCompile(`\[([^\]]*)\]\([^)]*\)`)
)

// markdownProse returns the lines of a Markdown text outside fenced code
// blocks.
func markdownProse(text string) []string {
	var out []string
	fence := ""
	for _, l := range strings.Split(text, "\n") {
		t := strings.TrimSpace(l)
		if fence != "" {
			if strings.HasPrefix(t, fence) {
				fence = ""
			}
			continue
		}
		if strings.HasPrefix(t, "```") || strings.HasPrefix(t, "~~~") {
			fence = t[:3]
			continue
		}
		out = append(out, l)
	}
	return out
}

// markdownHeading returns an ATX heading's text.
func markdownHeading(line string) (string, bool) {
	t := strings.TrimLeft(line, "#")
	n := len(line) - len(t)
	if n == 0 || n > 6 || !strings.HasPrefix(t, " ") {
		return "", false
	}
	return strings.TrimSpace(strings.TrimRight(strings.TrimSpace(t), "#")), true
}

// headingAnchor is GitHub's anchor for a heading text: the text without
// Markdown, in lower case, without characters other than letters, digits,
// spaces, "-" and "_", and spaces as "-".
func headingAnchor(text string) string {
	text = headingLinkRE.ReplaceAllString(text, "$1")
	var b strings.Builder
	for _, r := range strings.ToLower(text) {
		switch {
		case r == ' ':
			b.WriteRune('-')
		case r == '-' || r == '_' || unicode.IsLetter(r) || unicode.IsDigit(r):
			b.WriteRune(r)
		}
	}
	return b.String()
}

// The Makefile's build uses the release build's flags: a static binary
// (CGO_ENABLED=0) without local paths (-trimpath), stripped, with the
// version stamped in.
func TestMakefileBuildFlags(t *testing.T) {
	t.Parallel()
	b, err := os.ReadFile("Makefile")
	if err != nil {
		t.Fatal(err)
	}
	mk := string(b)
	for _, want := range []string{"CGO_ENABLED=0", "go build -trimpath", "-s -w", "-X main.version=", "go run ./tools/release build"} {
		if !strings.Contains(mk, want) {
			t.Errorf("Makefile lacks %q", want)
		}
	}
	for _, line := range strings.Split(mk, "\n") {
		if strings.HasPrefix(line, "    ") {
			t.Errorf("recipe line indented with spaces, not a tab: %q", line)
		}
	}
}

// make images builds the container image for the platforms the release
// workflow publishes, as CI's package job does, and never pushes it.
func TestMakefileImagesPlatforms(t *testing.T) {
	t.Parallel()
	mk, err := os.ReadFile("Makefile")
	if err != nil {
		t.Fatal(err)
	}
	wf, err := os.ReadFile(".github/workflows/release.yml")
	if err != nil {
		t.Fatal(err)
	}
	platforms := regexp.MustCompile(`--platform (\S+)`)
	published := platforms.FindSubmatch(wf)
	if published == nil {
		t.Fatal("release.yml: no --platform list")
	}
	recipe := makeRecipe(string(mk), "images")
	if recipe == "" {
		t.Fatal("Makefile has no images target")
	}
	if !strings.Contains(recipe, "docker buildx build") {
		t.Errorf("images does not use docker buildx build:\n%s", recipe)
	}
	got := platforms.FindStringSubmatch(recipe)
	if got == nil || got[1] != string(published[1]) {
		t.Errorf("images builds %v, release.yml publishes %s", got, published[1])
	}
	if strings.Contains(recipe, "--push") {
		t.Errorf("images pushes the image:\n%s", recipe)
	}
	if !regexp.MustCompile(`(?m)^\.PHONY:.*\bimages\b`).MatchString(string(mk)) {
		t.Error("images is not listed in .PHONY")
	}
}

// makeRecipe returns the recipe lines (tab-indented) of a Makefile target.
func makeRecipe(mk, target string) string {
	var b strings.Builder
	in := false
	for _, line := range strings.Split(mk, "\n") {
		switch {
		case strings.HasPrefix(line, target+":"):
			in = true
		case in && strings.HasPrefix(line, "\t"):
			b.WriteString(line + "\n")
		case in:
			return b.String()
		}
	}
	return b.String()
}

// The Makefile takes the version from git: the tag on the commit, else
// git describe (the last tag, commits since, the commit, -dirty), else
// nothing, so Go's own build information names the commit.
func TestMakefileVersionFromGit(t *testing.T) {
	t.Parallel()
	for _, tool := range []string{"make", "git"} {
		if _, err := exec.LookPath(tool); err != nil {
			t.Skipf("%s is not installed", tool)
		}
	}
	mk, err := os.ReadFile("Makefile")
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	run := func(args ...string) string {
		t.Helper()
		cmd := exec.Command(args[0], args[1:]...)
		cmd.Dir = dir
		cmd.Env = append(os.Environ(), "GIT_CONFIG_GLOBAL=/dev/null", "GIT_CONFIG_NOSYSTEM=1",
			"GIT_AUTHOR_NAME=t", "GIT_AUTHOR_EMAIL=t@x.test", "GIT_COMMITTER_NAME=t", "GIT_COMMITTER_EMAIL=t@x.test")
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("%v: %v\n%s", args, err, out)
		}
		return strings.TrimSpace(string(out))
	}
	if err := os.WriteFile(dir+"/Makefile", mk, 0o644); err != nil {
		t.Fatal(err)
	}
	run("git", "init", "-q")
	run("git", "add", "Makefile")
	run("git", "commit", "-q", "-m", "one")
	if got := run("make", "-s", "version"); got != "" {
		t.Errorf("no tag: version %q, want empty", got)
	}
	run("git", "tag", "-a", "v1.2.3", "-m", "v1.2.3")
	if got := run("make", "-s", "version"); got != "1.2.3" {
		t.Errorf("tagged: version %q, want 1.2.3", got)
	}
	if got := run("make", "-s", "version", "VERSION=9.9.9"); got != "9.9.9" {
		t.Errorf("given: version %q, want 9.9.9", got)
	}
	run("git", "commit", "-q", "--allow-empty", "-m", "two")
	if got := run("make", "-s", "version"); !strings.HasPrefix(got, "1.2.3-1-g") || strings.HasSuffix(got, "-dirty") {
		t.Errorf("after the tag: version %q, want 1.2.3-1-g<commit>", got)
	}
	if err := os.WriteFile(dir+"/Makefile", append(mk, '\n'), 0o644); err != nil {
		t.Fatal(err)
	}
	if got := run("make", "-s", "version"); !strings.HasSuffix(got, "-dirty") {
		t.Errorf("uncommitted change: version %q, want -dirty", got)
	}
}

// goDirective returns the version of the go directive in a go.mod text.
func goDirective(text string) string {
	for _, line := range strings.Split(text, "\n") {
		if f := strings.Fields(line); len(f) == 2 && f[0] == "go" {
			return f[1]
		}
	}
	return ""
}

// Spec: release / The required Go version has the standard library's fixes
func TestGoVersionPinned(t *testing.T) {
	t.Parallel()
	b, err := os.ReadFile("go.mod")
	if err != nil {
		t.Fatal(err)
	}
	v := goDirective(string(b))
	// A patch version (1.27.5, not 1.27), so an older toolchain fetches the
	// release with the fixes before it builds.
	if !regexp.MustCompile(`^1\.\d+\.\d+$`).MatchString(v) {
		t.Fatalf("go.mod's go directive is %q: name the patch release with the standard library's latest security fixes, as 1.27.5", v)
	}
	readme, err := os.ReadFile("README.md")
	if err != nil {
		t.Fatal(err)
	}
	if want := "**Go " + v + " or newer**"; !strings.Contains(string(readme), want) {
		t.Errorf("README.md does not say %s, the version go.mod requires", want)
	}
}
