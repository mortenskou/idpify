package main

// A check of the GitHub workflow files for the rules in the release-pipeline
// spec: only GitHub-owned actions or the repository's own workflows, pinned
// by commit hash; read-only by default; write access only in the two
// publishing jobs; publishing only after the CI workflow. It reads the subset
// of YAML the workflows use (block mappings and lists, flow lists, block
// scalars) and reports anything else rather than skipping it.

import (
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
)

type yamlLine struct {
	n      int // 1-based line number
	indent int // column of the key (after "- " for list items)
	dash   bool
	key    string
	value  string
}

var (
	usesOK = regexp.MustCompile(`^(\./\.github/workflows/[A-Za-z0-9_.-]+\.ya?ml|actions/[A-Za-z0-9_.-]+@[0-9a-f]{40})$`)
	keyRE  = regexp.MustCompile(`^([A-Za-z0-9_.<-]+):(?:\s+(.*))?$`)
)

// stripComment removes a " #" comment outside quotes.
func stripComment(s string) string {
	var q rune
	for i, r := range s {
		switch {
		case q != 0:
			if r == q {
				q = 0
			}
		case r == '\'' || r == '"':
			q = r
		case r == '#' && (i == 0 || s[i-1] == ' '):
			return strings.TrimRight(s[:i], " ")
		}
	}
	return s
}

// parseYAML splits a workflow into lines with their structure. Block scalar
// contents (run: |) are skipped.
func parseYAML(name, text string) ([]yamlLine, []string) {
	var out []yamlLine
	var problems []string
	skipAbove := -1
	for i, raw := range strings.Split(text, "\n") {
		n := i + 1
		trimmed := strings.TrimLeft(raw, " ")
		indent := len(raw) - len(trimmed)
		if skipAbove >= 0 {
			if strings.TrimSpace(raw) == "" || indent > skipAbove {
				continue
			}
			skipAbove = -1
		}
		if strings.HasPrefix(raw[indent:], "\t") {
			problems = append(problems, fmt.Sprintf("%s:%d: tab indentation is not supported", name, n))
			continue
		}
		content := stripComment(trimmed)
		if content == "" || content == "---" {
			continue
		}
		l := yamlLine{n: n, indent: indent}
		if content == "-" || strings.HasPrefix(content, "- ") {
			l.dash = true
			content = strings.TrimSpace(strings.TrimPrefix(content, "-"))
			l.indent = indent + 2
		}
		if m := keyRE.FindStringSubmatch(content); m != nil {
			l.key, l.value = m[1], strings.TrimSpace(m[2])
		} else {
			l.value = content
		}
		v := l.value
		switch {
		case l.key == "<<" || strings.HasPrefix(v, "&") || strings.HasPrefix(v, "*"):
			problems = append(problems, fmt.Sprintf("%s:%d: YAML anchors and aliases are not supported", name, n))
		case strings.HasPrefix(v, "{"):
			problems = append(problems, fmt.Sprintf("%s:%d: flow mappings ({...}) are not supported; use a block mapping", name, n))
		case v == "|" || v == ">" || strings.HasPrefix(v, "|-") || strings.HasPrefix(v, "|+") || strings.HasPrefix(v, ">-") || strings.HasPrefix(v, ">+"):
			skipAbove = l.indent // the block's lines are indented past its key
		}
		out = append(out, l)
	}
	return out, problems
}

// children returns the lines nested under lines[i]: those after it that are
// more indented, up to the first that is not. A list item counts from the
// column after its "- ", so items are nested under their key.
func children(lines []yamlLine, i int) []yamlLine {
	var out []yamlLine
	for _, l := range lines[i+1:] {
		if l.indent <= lines[i].indent {
			break
		}
		out = append(out, l)
	}
	return out
}

// direct returns the lines of block that are at its smallest indentation.
func direct(block []yamlLine) []yamlLine {
	if len(block) == 0 {
		return nil
	}
	min := block[0].indent
	for _, l := range block {
		if l.indent < min {
			min = l.indent
		}
	}
	var out []yamlLine
	for _, l := range block {
		if l.indent == min {
			out = append(out, l)
		}
	}
	return out
}

func unquote(s string) string { return strings.Trim(s, `'"`) }

// flowList reads "[a, b]" or a scalar "a".
func flowList(v string) []string {
	v = strings.TrimSpace(v)
	if strings.HasPrefix(v, "[") && strings.HasSuffix(v, "]") {
		var out []string
		for _, p := range strings.Split(v[1:len(v)-1], ",") {
			if p = unquote(strings.TrimSpace(p)); p != "" {
				out = append(out, p)
			}
		}
		return out
	}
	if v == "" {
		return nil
	}
	return []string{unquote(v)}
}

// checkWorkflow returns the rule violations in one workflow file.
func checkWorkflow(name, text string) []string {
	lines, problems := parseYAML(name, text)
	add := func(n int, format string, args ...any) {
		problems = append(problems, fmt.Sprintf("%s:%d: ", name, n)+fmt.Sprintf(format, args...))
	}

	for _, l := range lines {
		if l.key == "pull_request_target" || strings.Contains(l.value, "pull_request_target") {
			add(l.n, "pull_request_target is not allowed; use pull_request")
		}
		if l.key == "uses" && !usesOK.MatchString(unquote(l.value)) {
			add(l.n, "action %s must be a GitHub-owned action (actions/<name>) pinned to a full commit hash, or a workflow of this repository", l.value)
		}
	}

	type job struct {
		line  yamlLine
		uses  string
		needs []string
	}
	jobs := map[string]*job{}
	topPerms := false
	for i, l := range lines {
		if l.indent != 0 || l.dash {
			continue
		}
		switch l.key {
		case "permissions":
			topPerms = true
			if l.value != "" {
				add(l.n, "permissions %q at the top level; the top level must have only contents: read", l.value)
				continue
			}
			for _, p := range direct(children(lines, i)) {
				if p.key != "contents" || p.value != "read" {
					add(p.n, "permission %s: %s granted at the top level; the top level must have only contents: read", p.key, p.value)
				}
			}
		case "jobs":
			for _, jl := range direct(children(lines, i)) {
				j := &job{line: jl}
				jobs[jl.key] = j
				for _, kl := range direct(children(lines, indexOf(lines, jl.n))) {
					switch kl.key {
					case "uses":
						j.uses = unquote(kl.value)
					case "needs":
						if kl.value != "" {
							j.needs = flowList(kl.value)
						} else {
							for _, nl := range children(lines, indexOf(lines, kl.n)) {
								if nl.dash && nl.key == "" {
									j.needs = append(j.needs, unquote(nl.value))
								}
							}
						}
					case "permissions":
						var perms []yamlLine
						if kl.value != "" {
							perms = []yamlLine{{n: kl.n, key: "all", value: kl.value}}
						} else {
							perms = direct(children(lines, indexOf(lines, kl.n)))
						}
						for _, p := range perms {
							if !strings.Contains(p.value, "write") {
								continue
							}
							allowed := name == "release.yml" && p.value == "write" &&
								(jl.key == "image" && p.key == "packages" || jl.key == "release" && p.key == "contents")
							if !allowed {
								add(p.n, "permission %s: %s granted to job %s; only release.yml's image (packages) and release (contents) jobs may write", p.key, p.value, jl.key)
							}
						}
					}
				}
			}
		}
	}
	if !topPerms {
		add(1, "no top-level permissions; set permissions: contents: read")
	}

	if name == "release.yml" {
		// Published binaries are built without restoring a cache, only
		// from the tagged source and the toolchain.
		for i, l := range lines {
			if l.key != "uses" || !strings.HasPrefix(unquote(l.value), "actions/setup-go@") {
				continue
			}
			off := false
			for _, m := range lines[i+1:] {
				if m.indent < l.indent || (m.dash && m.indent <= l.indent) {
					break
				}
				off = off || (m.key == "cache" && unquote(m.value) == "false")
			}
			if !off {
				add(l.n, "setup-go in the release workflow must set cache: false")
			}
		}
		var checks []string
		for n, j := range jobs {
			if j.uses == "./.github/workflows/ci.yml" {
				checks = append(checks, n)
			}
		}
		sort.Strings(checks)
		if len(checks) == 0 {
			add(1, "no job runs ./.github/workflows/ci.yml")
		}
		for _, pub := range []string{"image", "release"} {
			j, ok := jobs[pub]
			if !ok {
				add(1, "no job %s", pub)
				continue
			}
			found := false
			for _, n := range j.needs {
				for _, c := range checks {
					found = found || n == c
				}
			}
			if !found {
				add(j.line.n, "job %s publishes but does not need the job that runs ci.yml (%s)", pub, strings.Join(checks, ", "))
			}
		}
	}
	return problems
}

func indexOf(lines []yamlLine, n int) int {
	for i, l := range lines {
		if l.n == n {
			return i
		}
	}
	return -1
}

// checkWorkflowDir checks every workflow file in dir; ci.yml and release.yml
// must exist.
func checkWorkflowDir(dir string) []string {
	var problems []string
	for _, want := range []string{"ci.yml", "release.yml"} {
		if _, err := os.Stat(filepath.Join(dir, want)); err != nil {
			problems = append(problems, fmt.Sprintf("%s: missing", filepath.Join(dir, want)))
		}
	}
	files, _ := filepath.Glob(filepath.Join(dir, "*.y*ml"))
	for _, f := range files {
		b, err := os.ReadFile(f)
		if err != nil {
			problems = append(problems, err.Error())
			continue
		}
		problems = append(problems, checkWorkflow(filepath.Base(f), string(b))...)
	}
	return problems
}
