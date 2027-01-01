// Command release builds idpify releases from a git tag. The GitHub
// workflows call it; it can also be run locally:
//
//	go run ./tools/release build -tag v1.2.3 -out dist
//	go run ./tools/release meta -tag v1.2.3 -image ghcr.io/mortenskou/idpify -existing-tags tags.txt
//	go run ./tools/release notes -tag v1.2.3 -out notes.md
//	go run ./tools/release assets -dir dist -names draft-assets.txt
//
// build validates the tag, cross-compiles static binaries for six platforms
// with the version built in, packs them with LICENSE, README.md,
// config.example.json and the docs/ pages into reproducible archives, and
// writes SHA256SUMS.
// meta prints the version, the image tags and whether the release is a
// pre-release and the latest one, as key=value lines for $GITHUB_OUTPUT.
// notes writes the release notes: the hand-written text of
// .github/release-notes/<tag>.md if there is one, then the install lines; it
// prints generate=true when GitHub's generated list of pull requests should
// follow, which is only without such a file.
// assets compares the built files with a draft release's asset names and
// fails naming each file found on only one side, so the release is published
// only complete.
package main

import (
	"archive/tar"
	"archive/zip"
	"compress/gzip"
	"crypto/sha256"
	"errors"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"time"
)

func main() { os.Exit(run(os.Args[1:], os.Stdout, os.Stderr)) }

func run(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		fmt.Fprintln(stderr, "usage: release build|meta|notes|assets [flags]")
		return 2
	}
	fs := flag.NewFlagSet("release "+args[0], flag.ContinueOnError)
	fs.SetOutput(stderr)
	tag := fs.String("tag", "", "release tag, vMAJOR.MINOR.PATCH[-PRERELEASE]")
	var err error
	switch args[0] {
	case "build":
		out := fs.String("out", "dist", "output directory (must be empty or missing)")
		targets := fs.String("targets", "", "comma-separated os/arch list (default: all six)")
		if fs.Parse(args[1:]) != nil {
			return 2
		}
		opts := buildOptions{Tag: *tag, Out: *out, Root: "."}
		if *targets != "" {
			for _, s := range strings.Split(*targets, ",") {
				goos, arch, ok := strings.Cut(strings.TrimSpace(s), "/")
				if !ok {
					fmt.Fprintf(stderr, "bad target %q, want os/arch\n", s)
					return 2
				}
				opts.Targets = append(opts.Targets, target{goos, arch})
			}
		}
		if e := os.Getenv("SOURCE_DATE_EPOCH"); e != "" {
			n, perr := strconv.ParseInt(e, 10, 64)
			if perr != nil {
				fmt.Fprintf(stderr, "SOURCE_DATE_EPOCH %q is not a number\n", e)
				return 2
			}
			opts.Epoch = n
		}
		err = build(opts)
	case "meta":
		image := fs.String("image", "ghcr.io/mortenskou/idpify", "image name")
		existing := fs.String("existing-tags", "", "file with the repository's tags, one per line")
		if fs.Parse(args[1:]) != nil {
			return 2
		}
		var tags []string
		if *existing != "" {
			b, rerr := os.ReadFile(*existing)
			if rerr != nil {
				fmt.Fprintln(stderr, rerr)
				return 1
			}
			tags = strings.Fields(string(b))
		}
		var m releaseMeta
		m, err = meta(*tag, *image, tags)
		if err == nil {
			fmt.Fprint(stdout, m.String())
		}
	case "notes":
		image := fs.String("image", "ghcr.io/mortenskou/idpify", "image name")
		repo := fs.String("repo", "mortenskou/idpify", "repository, owner/name")
		dir := fs.String("dir", ".github/release-notes", "directory of hand-written notes, <tag>.md")
		changelog := fs.String("changelog", "CHANGELOG.md", "changelog whose section for the version is the notes when there is no notes file")
		out := fs.String("out", "", "file to write the notes to")
		if fs.Parse(args[1:]) != nil {
			return 2
		}
		if *out == "" {
			fmt.Fprintln(stderr, "notes: -out is required")
			return 2
		}
		var text string
		var generate bool
		text, generate, err = notes(*tag, *image, *repo, *dir, *changelog)
		if err == nil {
			err = os.WriteFile(*out, []byte(text), 0o644)
		}
		if err == nil {
			fmt.Fprintf(stdout, "generate=%t\n", generate)
		}
	case "assets":
		dir := fs.String("dir", "dist", "directory of the built release files")
		names := fs.String("names", "", "file with the draft release's asset names, one per line")
		if fs.Parse(args[1:]) != nil {
			return 2
		}
		if *names == "" {
			fmt.Fprintln(stderr, "assets: -names is required")
			return 2
		}
		b, rerr := os.ReadFile(*names)
		if rerr != nil {
			fmt.Fprintln(stderr, rerr)
			return 1
		}
		var problems []string
		problems, err = compareAssets(*dir, strings.Fields(string(b)))
		if err == nil && len(problems) > 0 {
			err = errors.New("the draft release does not hold exactly the built files:\n  " + strings.Join(problems, "\n  "))
		}
	default:
		fmt.Fprintf(stderr, "unknown command %q, want build, meta, notes or assets\n", args[0])
		return 2
	}
	if err != nil {
		fmt.Fprintln(stderr, "release:", err)
		return 1
	}
	return 0
}

// ---- notes ----

// notes returns the release notes for tag: the hand-written text of
// <dir>/<tag>.md when that file exists, else the changelog's section for the
// version, then the install instructions. generate reports whether GitHub's
// generated list of pull requests should follow, which is only when there is
// neither.
func notes(tag, image, repo, dir, changelog string) (text string, generate bool, err error) {
	if _, err := parseTag(tag); err != nil {
		return "", false, err
	}
	version := strings.TrimPrefix(tag, "v")
	install := "## Install\n\n```sh\n" +
		"docker pull " + image + ":" + version + "\n" +
		"go install github.com/" + repo + "@" + tag + "\n" +
		"```\n\nOr download an archive below and check it with `sha256sum -c SHA256SUMS`.\n"
	b, err := os.ReadFile(filepath.Join(dir, tag+".md"))
	if errors.Is(err, fs.ErrNotExist) {
		section, err := changelogSection(changelog, version)
		if err != nil {
			return "", false, err
		}
		if section == "" {
			return install, true, nil
		}
		return section + "\n\n" + install, false, nil
	}
	if err != nil {
		return "", false, err
	}
	return strings.TrimSpace(string(b)) + "\n\n" + install, false, nil
}

// checkNotesDir returns the problems of the hand-written notes in dir: a file
// that is not named <tag>.md for a tag the release workflow publishes, an empty
// one, and relative links, which the release page would resolve against the
// release's own address. A missing directory has no problems.
func checkNotesDir(dir string) []string {
	entries, err := os.ReadDir(dir)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return []string{err.Error()}
	}
	var problems []string
	for _, e := range entries {
		name := e.Name()
		tag, ok := strings.CutSuffix(name, ".md")
		v, perr := parseTag(tag)
		if !ok || e.IsDir() || perr != nil || publishable(tag, v) != nil {
			problems = append(problems, fmt.Sprintf("%s: not named after a tag the release workflow publishes (v1.2.3.md or v1.2.3-rc.1.md)", name))
			continue
		}
		b, err := os.ReadFile(filepath.Join(dir, name))
		if err != nil {
			problems = append(problems, fmt.Sprintf("%s: %v", name, err))
			continue
		}
		if strings.TrimSpace(string(b)) == "" {
			problems = append(problems, name+": empty")
			continue
		}
		for _, m := range markdownLinkRE.FindAllStringSubmatch(string(b), -1) {
			if !schemeRE.MatchString(m[1]) {
				problems = append(problems, fmt.Sprintf("%s: relative link %q does not resolve on the release page; use a full URL", name, m[1]))
			}
		}
	}
	return problems
}

// ---- changelog ----

// changelogHeadingRE matches a version section's heading; changelogVersions
// are the level-two headings of a changelog.
var (
	changelogHeadingRE = regexp.MustCompile(`^## \[(\d+\.\d+\.\d+)\] - (\d{4}-\d{2}-\d{2})$`)
	changelogLevelTwo  = regexp.MustCompile(`(?m)^## .*$`)
)

// changelogSection returns the text of the changelog's section for version,
// without its heading, or "" when the file or the section does not exist.
func changelogSection(path, version string) (string, error) {
	b, err := os.ReadFile(path)
	if errors.Is(err, fs.ErrNotExist) {
		return "", nil
	}
	if err != nil {
		return "", err
	}
	text := string(b)
	heads := changelogLevelTwo.FindAllStringIndex(text, -1)
	for i, h := range heads {
		m := changelogHeadingRE.FindStringSubmatch(text[h[0]:h[1]])
		if m == nil || m[1] != version {
			continue
		}
		end := len(text)
		if i+1 < len(heads) {
			end = heads[i+1][0]
		}
		return strings.TrimSpace(text[h[1]:end]), nil
	}
	return "", nil
}

// checkChangelog returns the problems of the changelog at path: a missing
// file, a level-two heading that is neither "## [X.Y.Z] - YYYY-MM-DD" nor a
// first "## [Unreleased]", versions twice or not newest first, an impossible
// date, relative links, and stable notes files in notesDir whose version has
// no section.
func checkChangelog(path, notesDir string) []string {
	name := filepath.Base(path)
	b, err := os.ReadFile(path)
	if err != nil {
		return []string{fmt.Sprintf("%s: %v", name, err)}
	}
	text := string(b)
	var problems []string
	have := map[string]bool{}
	var prev *semver
	for i, h := range changelogLevelTwo.FindAllString(text, -1) {
		if h == "## [Unreleased]" && i == 0 {
			continue
		}
		m := changelogHeadingRE.FindStringSubmatch(h)
		if m == nil {
			problems = append(problems, fmt.Sprintf("%s: heading %q is not \"## [X.Y.Z] - YYYY-MM-DD\" (or a first \"## [Unreleased]\")", name, h))
			continue
		}
		v, err := parseTag("v" + m[1])
		if err != nil {
			problems = append(problems, fmt.Sprintf("%s: %q: %v", name, h, err))
			continue
		}
		if _, err := time.Parse(time.DateOnly, m[2]); err != nil {
			problems = append(problems, fmt.Sprintf("%s: %q: date %s is not a date", name, h, m[2]))
		}
		switch {
		case have[m[1]]:
			problems = append(problems, fmt.Sprintf("%s: version %s is listed twice", name, m[1]))
		case prev != nil && compare(v, *prev) >= 0:
			problems = append(problems, fmt.Sprintf("%s: version %s is below %s; list the newest first", name, m[1], prev.String()))
		}
		have[m[1]] = true
		prev = &v
	}
	for _, m := range markdownLinkRE.FindAllStringSubmatch(text, -1) {
		if !schemeRE.MatchString(m[1]) {
			problems = append(problems, fmt.Sprintf("%s: relative link %q; use a full URL, as the release page and the website show this text", name, m[1]))
		}
	}
	entries, _ := os.ReadDir(notesDir)
	for _, e := range entries {
		tag, ok := strings.CutSuffix(e.Name(), ".md")
		v, err := parseTag(tag)
		if !ok || err != nil || v.Pre != "" {
			continue
		}
		if !have[strings.TrimPrefix(tag, "v")] {
			problems = append(problems, fmt.Sprintf("%s: %s has no section for its version in %s", e.Name(), e.Name(), name))
		}
	}
	return problems
}

var (
	markdownLinkRE = regexp.MustCompile(`\]\(\s*<?([^)\s>]+)`)
	schemeRE       = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9+.-]*:`)
)

// ---- assets ----

// compareAssets compares the regular files in dir, the release build's output,
// with the asset names of a draft release, and returns one problem per name
// found on only one side.
func compareAssets(dir string, draft []string) ([]string, error) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, err
	}
	built := map[string]bool{}
	for _, e := range entries {
		if e.Type().IsRegular() {
			built[e.Name()] = true
		}
	}
	inDraft := map[string]bool{}
	var problems []string
	for _, name := range draft {
		if inDraft[name] {
			continue
		}
		inDraft[name] = true
		if !built[name] {
			problems = append(problems, name+": in the draft, not built")
		}
	}
	var missing []string
	for name := range built {
		if !inDraft[name] {
			missing = append(missing, name+": built, not in the draft")
		}
	}
	sort.Strings(missing)
	return append(problems, missing...), nil
}

// ---- tags ----

var tagRE = regexp.MustCompile(`^v(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)(-[0-9A-Za-z-]+(\.[0-9A-Za-z-]+)*)?$`)

// semver is a parsed release tag.
type semver struct {
	Major, Minor, Patch int
	Pre                 string // without the leading '-'
}

func (v semver) String() string {
	s := fmt.Sprintf("%d.%d.%d", v.Major, v.Minor, v.Patch)
	if v.Pre != "" {
		s += "-" + v.Pre
	}
	return s
}

var errTagFormat = errors.New("want a tag of the form vMAJOR.MINOR.PATCH or vMAJOR.MINOR.PATCH-PRERELEASE, such as v1.2.3 or v1.2.3-rc.1")

func parseTag(tag string) (semver, error) {
	m := tagRE.FindStringSubmatch(tag)
	if m == nil {
		return semver{}, fmt.Errorf("invalid tag %q: %w", tag, errTagFormat)
	}
	var v semver
	var err error
	for i, p := range []*int{&v.Major, &v.Minor, &v.Patch} {
		if *p, err = strconv.Atoi(m[i+1]); err != nil {
			return semver{}, fmt.Errorf("invalid tag %q: %w", tag, errTagFormat)
		}
	}
	v.Pre = strings.TrimPrefix(m[4], "-")
	return v, nil
}

// ---- build ----

type target struct{ OS, Arch string }

func (t target) String() string { return t.OS + "/" + t.Arch }

// allTargets is every platform a release is built for.
var allTargets = []target{
	{"linux", "amd64"}, {"linux", "arm64"},
	{"darwin", "amd64"}, {"darwin", "arm64"},
	{"windows", "amd64"}, {"windows", "arm64"},
}

func hostTarget() target { return target{runtime.GOOS, runtime.GOARCH} }

type buildOptions struct {
	Tag     string
	Out     string   // output directory; must be missing or empty
	Root    string   // module root to build
	Targets []target // default allTargets
	Epoch   int64    // modification time of archive entries (SOURCE_DATE_EPOCH)
}

func build(o buildOptions) error {
	if _, err := parseTag(o.Tag); err != nil {
		return err
	}
	if entries, err := os.ReadDir(o.Out); err == nil && len(entries) > 0 {
		return fmt.Errorf("output directory %s is not empty", o.Out)
	} else if err != nil && !os.IsNotExist(err) {
		return err
	}
	// The README links the pages under docs/, so they travel with it.
	docs, err := filepath.Glob(filepath.Join(o.Root, "docs", "*.md"))
	if err != nil {
		return err
	}
	if len(docs) == 0 {
		return fmt.Errorf("no documentation pages in %s", filepath.Join(o.Root, "docs"))
	}
	// So does the test API's OpenAPI description, which the pages link.
	openapi := filepath.Join(o.Root, "docs", "test-api.openapi.json")
	if _, err := os.Stat(openapi); err != nil {
		return fmt.Errorf("the test API's OpenAPI description: %w", err)
	}
	docs = append(docs, openapi)
	if _, err := os.Stat(filepath.Join(o.Root, "CHANGELOG.md")); err != nil {
		return fmt.Errorf("CHANGELOG.md: %w", err)
	}
	sort.Strings(docs)
	v, _ := parseTag(o.Tag)
	targets := o.Targets
	if len(targets) == 0 {
		targets = allTargets
	}
	mtime := time.Unix(o.Epoch, 0).UTC()
	if o.Epoch == 0 {
		mtime = time.Date(1980, 1, 1, 0, 0, 0, 0, time.UTC) // earliest zip time
	}
	if err := os.MkdirAll(o.Out, 0o755); err != nil {
		return err
	}
	tmp, err := os.MkdirTemp("", "idpify-release-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(tmp)

	var names []string
	for _, t := range targets {
		exe := "idpify"
		if t.OS == "windows" {
			exe += ".exe"
		}
		bin := filepath.Join(tmp, t.OS+"_"+t.Arch, exe)
		cmd := exec.Command("go", "build", "-trimpath",
			"-ldflags", "-s -w -buildid= -X main.version="+v.String(), "-o", bin, ".")
		cmd.Dir = o.Root
		cmd.Env = append(os.Environ(), "CGO_ENABLED=0", "GOOS="+t.OS, "GOARCH="+t.Arch)
		if out, err := cmd.CombinedOutput(); err != nil {
			return fmt.Errorf("go build %s: %v\n%s", t, err, out)
		}
		base := fmt.Sprintf("idpify_%s_%s_%s", v, t.OS, t.Arch)
		files := []archiveFile{
			{exe, bin, 0o755},
			{"LICENSE", filepath.Join(o.Root, "LICENSE"), 0o644},
			{"README.md", filepath.Join(o.Root, "README.md"), 0o644},
			{"CHANGELOG.md", filepath.Join(o.Root, "CHANGELOG.md"), 0o644},
			{"config.example.json", filepath.Join(o.Root, "config.example.json"), 0o644},
		}
		for _, d := range docs {
			files = append(files, archiveFile{"docs/" + filepath.Base(d), d, 0o644})
		}
		name := base + ".tar.gz"
		write := writeTarGz
		if t.OS == "windows" {
			name, write = base+".zip", writeZip
		}
		if err := write(filepath.Join(o.Out, name), base, files, mtime); err != nil {
			return fmt.Errorf("%s: %w", name, err)
		}
		names = append(names, name)
	}
	return writeSums(o.Out, names)
}

type archiveFile struct {
	Name string // name inside the archive's top-level folder
	Path string // source on disk
	Mode int64
}

// writeTarGz writes a gzip-compressed tar with fixed owners, modes and times
// and no gzip name or time, so equal inputs give equal bytes.
func writeTarGz(path, dir string, files []archiveFile, mtime time.Time) error {
	f, err := os.Create(path)
	if err != nil {
		return err
	}
	gz, _ := gzip.NewWriterLevel(f, gzip.BestCompression)
	tw := tar.NewWriter(gz)
	for _, af := range files {
		b, err := os.ReadFile(af.Path)
		if err != nil {
			f.Close()
			return err
		}
		h := &tar.Header{Name: dir + "/" + af.Name, Mode: af.Mode, Size: int64(len(b)),
			ModTime: mtime, Typeflag: tar.TypeReg, Format: tar.FormatUSTAR}
		if err := tw.WriteHeader(h); err != nil {
			f.Close()
			return err
		}
		if _, err := tw.Write(b); err != nil {
			f.Close()
			return err
		}
	}
	if err := errors.Join(tw.Close(), gz.Close()); err != nil {
		f.Close()
		return err
	}
	return f.Close()
}

// writeZip writes a zip with fixed modes and times.
func writeZip(path, dir string, files []archiveFile, mtime time.Time) error {
	f, err := os.Create(path)
	if err != nil {
		return err
	}
	zw := zip.NewWriter(f)
	for _, af := range files {
		b, err := os.ReadFile(af.Path)
		if err != nil {
			f.Close()
			return err
		}
		h := &zip.FileHeader{Name: dir + "/" + af.Name, Method: zip.Deflate, Modified: mtime}
		h.SetMode(fs.FileMode(af.Mode))
		w, err := zw.CreateHeader(h)
		if err != nil {
			f.Close()
			return err
		}
		if _, err := w.Write(b); err != nil {
			f.Close()
			return err
		}
	}
	if err := zw.Close(); err != nil {
		f.Close()
		return err
	}
	return f.Close()
}

// writeSums writes SHA256SUMS in the format sha256sum -c reads.
func writeSums(dir string, names []string) error {
	sort.Strings(names)
	var b strings.Builder
	for _, n := range names {
		data, err := os.ReadFile(filepath.Join(dir, n))
		if err != nil {
			return err
		}
		fmt.Fprintf(&b, "%x  %s\n", sha256.Sum256(data), n)
	}
	return os.WriteFile(filepath.Join(dir, "SHA256SUMS"), []byte(b.String()), 0o644)
}

// ---- meta ----

// releaseMeta is what the workflows need to publish a release.
type releaseMeta struct {
	Version    string
	Prerelease bool
	Latest     bool
	ImageTags  []string // full references
}

// String gives key=value lines for $GITHUB_OUTPUT; empty for a zero value.
func (m releaseMeta) String() string {
	if m.Version == "" {
		return ""
	}
	return fmt.Sprintf("version=%s\nprerelease=%t\nlatest=%t\nimage_tags=%s\n",
		m.Version, m.Prerelease, m.Latest, strings.Join(m.ImageTags, ","))
}

// meta computes the image tags and release flags for tag, given the
// repository's existing tags. A pre-release gets only its full version. A
// stable version also gets MAJOR.MINOR, and "latest" when no existing stable
// tag is higher.
func meta(tag, image string, existing []string) (releaseMeta, error) {
	v, err := parseTag(tag)
	if err != nil {
		return releaseMeta{}, err
	}
	if err := publishable(tag, v); err != nil {
		return releaseMeta{}, err
	}
	m := releaseMeta{Version: v.String(), Prerelease: v.Pre != ""}
	m.ImageTags = []string{image + ":" + v.String()}
	if m.Prerelease {
		return m, nil
	}
	m.ImageTags = append(m.ImageTags, fmt.Sprintf("%s:%d.%d", image, v.Major, v.Minor))
	m.Latest = true
	for _, t := range existing {
		o, err := parseTag(t)
		if err != nil || o.Pre != "" {
			continue
		}
		if compare(o, v) > 0 {
			m.Latest = false
		}
	}
	if m.Latest {
		m.ImageTags = append(m.ImageTags, image+":latest")
	}
	return m, nil
}

// publishable checks the rules of the versioning policy (docs/versioning.md)
// for a tag that is about to be published. Builds that publish nothing (the
// CI dry run, local builds) do not call it.
func publishable(tag string, v semver) error {
	if v.Major < 1 {
		return fmt.Errorf("tag %q: releases start at 1.0.0", tag)
	}
	if v.Pre != "" && !preReleaseRE.MatchString(v.Pre) {
		return fmt.Errorf("tag %q: a pre-release ends in -alpha.N, -beta.N or -rc.N, with N a number from 1, such as v1.0.0-rc.1", tag)
	}
	return nil
}

// preReleaseRE is the one pre-release form a published tag may have.
var preReleaseRE = regexp.MustCompile(`^(alpha|beta|rc)\.[1-9][0-9]*$`)

// compare orders stable versions by MAJOR, MINOR, PATCH.
func compare(a, b semver) int {
	for _, d := range []int{a.Major - b.Major, a.Minor - b.Minor, a.Patch - b.Patch} {
		if d != 0 {
			return d
		}
	}
	return 0
}
