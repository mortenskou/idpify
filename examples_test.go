package main

// Checks that keep the usage examples in examples/ correct: each is
// documented and listed, its configurations load, its scripts parse, its
// pipeline files follow the workflow rules, it names one IdPify version, it
// holds no secrets, and its dependencies are pinned. The examples are run by
// tools/examples.sh (the examples CI job); its behaviour is tested here on
// fixtures under testdata/examples.

import (
	"encoding/json"
	"fmt"
	"maps"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strings"
	"sync"
	"testing"

	"github.com/mortenskou/idpify/internal/config"
)

const examplesDir = "examples"

// requiredExamples are the examples the repository promises. A missing one
// fails the documentation check, so an empty or deleted folder cannot pass.
var requiredExamples = []string{
	// Running by hand.
	"run-binary",
	"run-docker",
	"run-compose-oauth2-proxy",
	"run-https-self-signed",
	"run-sessions-across-restarts",
	"run-admin-ui-tour",
	// Pipelines.
	"ci-shell",
	"ci-github-actions",
	"ci-gitlab",
	"ci-azure-pipelines",
	"ci-seeding",
	"ci-test-api",
	"ci-security-faults",
	"ci-playwright",
	// Protocols.
	"oidc-code-flow-curl",
	"oidc-client-credentials",
	"oidc-spa-cors",
	"oidc-device-flow",
	"oidc-ciba",
	"oidc-token-exchange",
	"oidc-dpop",
	"oidc-backchannel-logout",
	"oidc-key-rotation",
	"saml-sp",
	"scim-receiver",
	// Emulation profiles.
	"emulate-providers",
	"emulate-entra-msal-python",
	"emulate-cognito-aws-jwt-verify",
	"emulate-okta-jwt-verifier-python",
	"emulate-okta-jwt-verifier-node",
	"emulate-auth0-python",
	"emulate-google-auth-python",
	"emulate-google-auth-node",
	"emulate-firebase-admin-python",
}

// exampleSections are the headings every example's README.md must have.
var exampleSections = []string{"What it shows", "Run it", "What to expect"}

// exampleDirs returns the names of the example directories in dir.
func exampleDirs(dir string) ([]string, error) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, err
	}
	var out []string
	for _, e := range entries {
		if e.IsDir() && !strings.HasPrefix(e.Name(), ".") {
			out = append(out, e.Name())
		}
	}
	return out, nil
}

// indexLinkRE matches a Markdown link target that points into an example
// directory of the index: "name/", "./name", "name/file".
var indexLinkRE = regexp.MustCompile(`\]\((?:\./)?([a-z0-9][a-z0-9-]*)(?:/[^)]*)?\)`)

// checkExamplesDocumented checks that dir exists, holds every required
// example, that each example has a README.md with the three sections, and
// that the index README.md links every example directory and no other.
func checkExamplesDocumented(dir string, required []string) []string {
	names, err := exampleDirs(dir)
	if err != nil {
		return []string{fmt.Sprintf("%s: %v", dir, err)}
	}
	var problems []string
	have := map[string]bool{}
	for _, n := range names {
		have[n] = true
	}
	for _, r := range required {
		if !have[r] {
			problems = append(problems, fmt.Sprintf("%s: required example %s is missing", dir, r))
		}
	}
	for _, n := range names {
		readme := filepath.Join(dir, n, "README.md")
		b, err := os.ReadFile(readme)
		if err != nil {
			problems = append(problems, fmt.Sprintf("%s: example %s has no README.md", readme, n))
			continue
		}
		headings := map[string]bool{}
		for _, l := range strings.Split(string(b), "\n") {
			if h, ok := strings.CutPrefix(l, "## "); ok {
				headings[strings.TrimSpace(h)] = true
			}
		}
		for _, s := range exampleSections {
			if !headings[s] {
				problems = append(problems, fmt.Sprintf("%s: example %s has no %q section", readme, n, s))
			}
		}
	}
	index := filepath.Join(dir, "README.md")
	b, err := os.ReadFile(index)
	if err != nil {
		return append(problems, fmt.Sprintf("%s: the index is missing", index))
	}
	linked := map[string]bool{}
	for _, m := range indexLinkRE.FindAllStringSubmatch(string(b), -1) {
		linked[m[1]] = true
	}
	for _, n := range names {
		if !linked[n] {
			problems = append(problems, fmt.Sprintf("%s: example %s is not linked", index, n))
		}
	}
	var links []string
	for l := range linked {
		links = append(links, l)
	}
	sort.Strings(links)
	for _, l := range links {
		if !have[l] {
			problems = append(problems, fmt.Sprintf("%s: links %s/, which does not exist", index, l))
		}
	}
	return problems
}

// Spec: release / Documented examples pass
func TestExamplesDocumented(t *testing.T) {
	t.Parallel()
	if p := checkExamplesDocumented(examplesDir, requiredExamples); len(p) != 0 {
		t.Fatalf("example documentation:\n%s", strings.Join(p, "\n"))
	}
}

// Spec: release / Example without run instructions
func TestExamplesDocumentedMissingPart(t *testing.T) {
	t.Parallel()
	p := checkExamplesDocumented("testdata/examples/docs", nil)
	if !hasProblem(p, "norun/README.md", "norun", `"Run it"`) {
		t.Fatalf("problems: %q", p)
	}
	if hasProblem(p, "good/README.md") {
		t.Fatalf("the documented example is reported: %q", p)
	}
}

// Spec: release / Index out of step
func TestExamplesIndexOutOfStep(t *testing.T) {
	t.Parallel()
	p := checkExamplesDocumented("testdata/examples/docs", nil)
	if !hasProblem(p, "README.md", "norun is not linked") || !hasProblem(p, "README.md", "gone/", "does not exist") {
		t.Fatalf("problems: %q", p)
	}
	if hasProblem(p, "good is not linked") {
		t.Fatalf("a linked example is reported: %q", p)
	}
}

// Spec: release / Examples folder missing
func TestExamplesFolderMissing(t *testing.T) {
	t.Parallel()
	if p := checkExamplesDocumented(filepath.Join(t.TempDir(), "examples"), requiredExamples); len(p) == 0 {
		t.Fatal("a missing folder passes")
	}
	p := checkExamplesDocumented("testdata/examples/docs", []string{"good", "run-binary"})
	if !hasProblem(p, "required example run-binary is missing") || hasProblem(p, "required example good") {
		t.Fatalf("problems: %q", p)
	}
}

// readEnvFile reads an example.env: NAME=value lines, # comments.
func readEnvFile(path string) (map[string]string, error) {
	env := map[string]string{}
	b, err := os.ReadFile(path)
	if os.IsNotExist(err) {
		return env, nil
	}
	if err != nil {
		return nil, err
	}
	for i, l := range strings.Split(string(b), "\n") {
		l = strings.TrimSpace(l)
		if l == "" || strings.HasPrefix(l, "#") {
			continue
		}
		k, v, ok := strings.Cut(l, "=")
		if !ok || !envNameRE.MatchString(k) {
			return nil, fmt.Errorf("%s:%d: not a NAME=value line", path, i+1)
		}
		env[k] = v
	}
	return env, nil
}

var (
	envNameRE = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*$`)
	// envRefRE matches ${NAME} and ${NAME:-default}; $${ is a literal and
	// is removed before matching.
	envRefRE = regexp.MustCompile(`\$\{([A-Za-z_][A-Za-z0-9_]*)(:-[^}]*)?\}`)
)

// exampleConfigs returns the IdPify configurations of one example: its
// JSON files with an issuer, admin or users key, and every IDPIFY_CONFIG
// block scalar in its YAML files, by file name.
func exampleConfigs(dir string) (map[string][]byte, error) {
	out := map[string][]byte{}
	err := filepath.WalkDir(dir, func(path string, d os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() && d.Name() == "node_modules" {
			return filepath.SkipDir
		}
		if d.IsDir() {
			return nil
		}
		b, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		switch filepath.Ext(path) {
		case ".json":
			var top map[string]any
			if json.Unmarshal(b, &top) != nil {
				// Not an object (or not JSON): a configuration must be one,
				// so it is loaded and reported only when it looks like one.
				if !strings.Contains(string(b), `"issuer"`) {
					return nil
				}
			} else if top["issuer"] == nil && top["admin"] == nil && top["users"] == nil {
				return nil
			}
			out[path] = b
		case ".yml", ".yaml":
			for i, block := range idpifyConfigBlocks(string(b)) {
				out[fmt.Sprintf("%s:%d", path, i+1)] = []byte(block)
			}
		}
		return nil
	})
	return out, err
}

// idpifyConfigBlocks returns the contents of every "IDPIFY_CONFIG: |" block
// scalar in a YAML text, without their indentation.
func idpifyConfigBlocks(text string) []string {
	var out []string
	lines := strings.Split(text, "\n")
	for i := 0; i < len(lines); i++ {
		l := lines[i]
		t := strings.TrimLeft(l, " ")
		t = strings.TrimPrefix(t, "- ")
		k, v, ok := strings.Cut(t, ":")
		if !ok || strings.TrimSpace(k) != "IDPIFY_CONFIG" {
			continue
		}
		v = strings.TrimSpace(stripComment(v))
		if v == "" || (v[0] != '|' && v[0] != '>') {
			continue
		}
		keyIndent := len(l) - len(strings.TrimLeft(l, " "))
		var block []string
		indent := -1
		for i+1 < len(lines) {
			n := lines[i+1]
			ni := len(n) - len(strings.TrimLeft(n, " "))
			if strings.TrimSpace(n) != "" && ni <= keyIndent {
				break
			}
			i++
			if indent < 0 && strings.TrimSpace(n) != "" {
				indent = ni
			}
			if len(n) >= indent && indent >= 0 {
				n = n[indent:]
			}
			block = append(block, n)
		}
		out = append(out, strings.Join(block, "\n"))
	}
	return out
}

var envMu sync.Mutex

// loadExampleConfig loads one example configuration with the server's
// loader, with exactly the variables in env: every variable the file names
// that env does not define is unset while it loads. A ${NAME} without a
// default that env does not define is reported by name.
func loadExampleConfig(name string, b []byte, env map[string]string) (*config.Config, error) {
	text := strings.ReplaceAll(string(b), "$${", "")
	var missing []string
	refs := map[string]bool{}
	for _, m := range envRefRE.FindAllStringSubmatch(text, -1) {
		refs[m[1]] = true
		if _, ok := env[m[1]]; !ok && m[2] == "" && !slices.Contains(missing, m[1]) {
			missing = append(missing, m[1])
		}
	}
	if len(missing) != 0 {
		return nil, fmt.Errorf("%s: %s not set in example.env (give a test value there, or a default with ${NAME:-value})", name, strings.Join(missing, ", "))
	}
	envMu.Lock()
	defer envMu.Unlock()
	for k := range refs {
		old, had := os.LookupEnv(k)
		if v, ok := env[k]; ok {
			os.Setenv(k, v)
		} else {
			os.Unsetenv(k)
		}
		defer func() {
			if had {
				os.Setenv(k, old)
			} else {
				os.Unsetenv(k)
			}
		}()
	}
	return config.Parse(name, b)
}

// checkExampleConfigs loads every configuration of every example in dir
// with that example's example.env.
// An example without any configuration is reported: every example runs
// IdPify with one.
func checkExampleConfigs(dir string) []string {
	names, err := exampleDirs(dir)
	if err != nil {
		return []string{fmt.Sprintf("%s: %v", dir, err)}
	}
	var problems []string
	for _, n := range names {
		ex := filepath.Join(dir, n)
		env, err := readEnvFile(filepath.Join(ex, "example.env"))
		if err != nil {
			problems = append(problems, err.Error())
			continue
		}
		configs, err := exampleConfigs(ex)
		if err != nil {
			problems = append(problems, err.Error())
			continue
		}
		if len(configs) == 0 {
			problems = append(problems, fmt.Sprintf("%s: example %s has no configuration", ex, n))
		}
		files := slices.Sorted(maps.Keys(configs))
		for _, f := range files {
			if _, err := loadExampleConfig(f, configs[f], env); err != nil {
				problems = append(problems, err.Error())
			}
		}
	}
	return problems
}

// Spec: release / Configurations load
// Not parallel: sets environment variables for the configuration loader.
func TestExampleConfigsLoad(t *testing.T) {
	if p := checkExampleConfigs(examplesDir); len(p) != 0 {
		t.Fatalf("example configurations:\n%s", strings.Join(p, "\n"))
	}
	if p := checkExampleConfigs("testdata/examples/configs"); hasProblem(p, "configs/ok") {
		t.Fatalf("fixture: %q", p)
	}
	env, err := readEnvFile("testdata/examples/configs/ok/example.env")
	if err != nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile("testdata/examples/configs/ok/config.json")
	if err != nil {
		t.Fatal(err)
	}
	c, err := loadExampleConfig("config.json", b, env)
	if err != nil {
		t.Fatal(err)
	}
	if c.Admin.Password != "test-only-admin-password" || c.Issuer != "http://localhost:8080" {
		t.Fatalf("variables not replaced: password %q, issuer %q", c.Admin.Password, c.Issuer)
	}
}

// Spec: release / Unknown setting
// Not parallel: sets environment variables for the configuration loader.
func TestExampleConfigUnknownSetting(t *testing.T) {
	p := checkExampleConfigs("testdata/examples/configs")
	if !hasProblem(p, "unknown/config.json", `"colour"`) {
		t.Fatalf("problems: %q", p)
	}
}

// Spec: release / Configuration embedded in a CI file
// Not parallel: sets environment variables for the configuration loader.
func TestExampleConfigInCIFile(t *testing.T) {
	p := checkExampleConfigs("testdata/examples/configs")
	if !hasProblem(p, "ci-unknown/.gitlab-ci.yml", `"api_kee"`) {
		t.Fatalf("problems: %q", p)
	}
}

// Spec: release / Undefined variable
// Not parallel: sets environment variables for the configuration loader.
func TestExampleConfigUndefinedVariable(t *testing.T) {
	t.Setenv("IDP_CLIENT_SECRET", "set in the environment, but not in example.env")
	p := checkExampleConfigs("testdata/examples/configs")
	if !hasProblem(p, "undefined/config.json", "IDP_CLIENT_SECRET") {
		t.Fatalf("problems: %q", p)
	}
}

// checkExampleScripts checks every *.sh under dir: a POSIX shell script
// (#!/bin/sh) that sets -eu and parses with sh -n. A run.sh also says how
// CI checks it, in a "# ci: run" or "# ci: syntax" line.
func checkExampleScripts(dir string) []string {
	var problems []string
	err := filepath.WalkDir(dir, func(path string, d os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() && d.Name() == "node_modules" {
			return filepath.SkipDir
		}
		if d.IsDir() || filepath.Ext(path) != ".sh" {
			return nil
		}
		b, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		text := string(b)
		if !strings.HasPrefix(text, "#!/bin/sh\n") {
			problems = append(problems, fmt.Sprintf("%s: the first line must be #!/bin/sh", path))
		}
		if !regexp.MustCompile(`(?m)^set -eu$`).MatchString(text) {
			problems = append(problems, fmt.Sprintf("%s: no set -eu line: the script must stop on errors and unset variables", path))
		}
		if d.Name() == "run.sh" && !regexp.MustCompile(`(?m)^# ci: (run|syntax)$`).MatchString(text) {
			problems = append(problems, fmt.Sprintf("%s: no \"# ci: run\" or \"# ci: syntax\" line", path))
		}
		if out, err := exec.Command("sh", "-n", path).CombinedOutput(); err != nil {
			problems = append(problems, fmt.Sprintf("%s: sh -n: %s", path, strings.TrimSpace(string(out))))
		}
		return nil
	})
	if err != nil {
		problems = append(problems, err.Error())
	}
	return problems
}

// Spec: release / Scripts parse
func TestExampleScriptsParse(t *testing.T) {
	t.Parallel()
	if p := checkExampleScripts(examplesDir); len(p) != 0 {
		t.Fatalf("example scripts:\n%s", strings.Join(p, "\n"))
	}
	if p := checkExampleScripts("testdata/examples/scripts/ok"); len(p) != 0 {
		t.Fatalf("fixture: %q", p)
	}
}

// Spec: release / Syntax error
func TestExampleScriptSyntaxError(t *testing.T) {
	t.Parallel()
	p := checkExampleScripts("testdata/examples/scripts")
	if !hasProblem(p, "unclosed/run.sh", "end of file") {
		t.Fatalf("problems: %q", p)
	}
	for _, want := range []string{"#!/bin/sh", "set -eu", "# ci:"} {
		if !hasProblem(p, "lax/run.sh", want) {
			t.Fatalf("no %q problem for lax/run.sh: %q", want, p)
		}
	}
	if hasProblem(p, "ok/run.sh") {
		t.Fatalf("the good script is reported: %q", p)
	}
}

// runExamples runs tools/examples.sh on dir with the extra environment and
// returns its output and exit status.
func runExamples(t *testing.T, dir string, env ...string) (string, int) {
	t.Helper()
	if _, err := os.Stat("tools/examples.sh"); err != nil {
		t.Fatalf("the example runner: %v", err)
	}
	cmd := exec.Command("sh", "tools/examples.sh", dir)
	// IDPIFY_BIN is set so the runner does not build IdPify for fixtures.
	cmd.Env = append(os.Environ(), append([]string{"IDPIFY_BIN=/nonexistent/idpify", "EXAMPLES_STRICT="}, env...)...)
	out, err := cmd.CombinedOutput()
	code := 0
	if ee, ok := err.(*exec.ExitError); ok {
		code = ee.ExitCode()
	} else if err != nil {
		t.Fatal(err)
	}
	return string(out), code
}

// Spec: release / All runnable examples pass
func TestExamplesRunner(t *testing.T) {
	t.Parallel()
	for _, strict := range []string{"", "1"} {
		out, code := runExamples(t, "testdata/examples/runner/pass", "EXAMPLES_STRICT="+strict)
		if code != 0 || !strings.Contains(out, "PASS pass") {
			t.Fatalf("strict %q: exit %d\n%s", strict, code, out)
		}
	}
}

// Spec: release / Expected outcome does not occur
func TestExamplesRunnerFailure(t *testing.T) {
	t.Parallel()
	out, code := runExamples(t, "testdata/examples/runner")
	if code == 0 {
		t.Fatalf("exit 0 with a failing example\n%s", out)
	}
	for _, want := range []string{"FAIL fail", "PASS pass", "the expected outcome did not occur"} {
		if !strings.Contains(out, want) {
			t.Fatalf("no %q in\n%s", want, out)
		}
	}
	if strings.Contains(out, "must not run") {
		t.Fatalf("an example with a missing tool ran\n%s", out)
	}
	// The failure is reported after the later examples ran too.
	if strings.Index(out, "PASS pass") < strings.Index(out, "FAIL fail") {
		t.Fatalf("pass is not run after fail\n%s", out)
	}
}

// Spec: release / Missing tool
func TestExamplesRunnerMissingTool(t *testing.T) {
	t.Parallel()
	out, code := runExamples(t, "testdata/examples/runner/notool")
	if code != 0 || !strings.Contains(out, "SKIP notool") || !strings.Contains(out, "idpify-no-such-tool") {
		t.Fatalf("not strict: exit %d\n%s", code, out)
	}
	out, code = runExamples(t, "testdata/examples/runner/notool", "EXAMPLES_STRICT=1")
	if code == 0 || !strings.Contains(out, "idpify-no-such-tool") {
		t.Fatalf("strict: exit %d\n%s", code, out)
	}
	if strings.Contains(out, "must not run") {
		t.Fatalf("an example with a missing tool ran\n%s", out)
	}
}

func needInterpreters(t *testing.T) {
	t.Helper()
	for _, tool := range []string{"python3", "node"} {
		if _, err := exec.LookPath(tool); err != nil {
			t.Skipf("%s is not installed: the syntax check needs it (the examples CI job has it)", tool)
		}
	}
}

// Spec: release / Syntax-only example parsed
func TestExamplesRunnerSyntaxOnly(t *testing.T) {
	t.Parallel()
	needInterpreters(t)
	out, code := runExamples(t, "testdata/examples/syntax/good", "EXAMPLES_STRICT=1")
	if code != 0 || !strings.Contains(out, "PASS good (syntax checked, not run: app.mjs app.py)") {
		t.Fatalf("exit %d\n%s", code, out)
	}
	if strings.Contains(out, "must not run") {
		t.Fatalf("the run script of a syntax-only example ran\n%s", out)
	}
}

// Spec: release / Syntax error in a library example
func TestExamplesRunnerSyntaxError(t *testing.T) {
	t.Parallel()
	needInterpreters(t)
	out, code := runExamples(t, "testdata/examples/syntax/bad")
	if code == 0 || !strings.Contains(out, "FAIL bad:") || !strings.Contains(out, "app.py does not parse") {
		t.Fatalf("exit %d\n%s", code, out)
	}
	if strings.Contains(out, "must not run") {
		t.Fatalf("the run script of a syntax-only example ran\n%s", out)
	}
}

// actionPins returns the actions a workflow uses, with the ref each is
// pinned to.
func actionPins(text string) map[string]string {
	pins := map[string]string{}
	lines, _ := parseYAML("", text)
	for _, l := range lines {
		if l.key == "uses" {
			if name, ref, ok := strings.Cut(unquote(l.value), "@"); ok {
				pins[name] = ref
			}
		}
	}
	return pins
}

// checkExamplePipelines checks the CI files of every example in dir: GitHub
// workflows with the repository's workflow rules and the action pins of
// ciYML (the repository's ci.yml), other YAML files for the subset the
// workflow check reads.
func checkExamplePipelines(dir, ciYML string) []string {
	pins := actionPins(ciYML)
	var problems []string
	err := filepath.WalkDir(dir, func(path string, d os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() && d.Name() == "node_modules" {
			return filepath.SkipDir
		}
		ext := filepath.Ext(path)
		if d.IsDir() || (ext != ".yml" && ext != ".yaml") {
			return nil
		}
		b, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		text := string(b)
		if filepath.Base(filepath.Dir(path)) != "workflows" || filepath.Base(filepath.Dir(filepath.Dir(path))) != ".github" {
			_, p := parseYAML(path, text)
			problems = append(problems, p...)
			return nil
		}
		problems = append(problems, checkWorkflow(path, text)...)
		lines, _ := parseYAML(path, text)
		for _, l := range lines {
			if l.key != "uses" {
				continue
			}
			name, ref, ok := strings.Cut(unquote(l.value), "@")
			if !ok || !strings.HasPrefix(name, "actions/") {
				continue // reported by checkWorkflow
			}
			switch want, used := pins[name]; {
			case !used:
				problems = append(problems, fmt.Sprintf("%s:%d: %s is not used by .github/workflows/ci.yml, so Dependabot keeps no pin of it current; use one of ci.yml's actions", path, l.n, name))
			case ref != want:
				problems = append(problems, fmt.Sprintf("%s:%d: %s@%s is not the commit .github/workflows/ci.yml uses (%s@%s)", path, l.n, name, ref, name, want))
			}
		}
		return nil
	})
	if err != nil {
		problems = append(problems, err.Error())
	}
	return problems
}

func readCIYML(t *testing.T) string {
	t.Helper()
	b, err := os.ReadFile(".github/workflows/ci.yml")
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// Spec: release / Pipeline examples conform
func TestExampleWorkflows(t *testing.T) {
	t.Parallel()
	if p := checkExamplePipelines(examplesDir, readCIYML(t)); len(p) != 0 {
		t.Fatalf("example pipelines:\n%s", strings.Join(p, "\n"))
	}
}

// Spec: release / Unpinned or outdated action
func TestExampleWorkflowUnpinned(t *testing.T) {
	t.Parallel()
	p := checkExamplePipelines("testdata/examples/pipelines", readCIYML(t))
	if !hasProblem(p, "bad/.github/workflows/tests.yml:10", "actions/checkout@v5") {
		t.Fatalf("unpinned action not reported: %q", p)
	}
	if !hasProblem(p, "bad/.github/workflows/tests.yml:11", "actions/setup-go", "ci.yml") {
		t.Fatalf("a pin other than ci.yml's not reported: %q", p)
	}
}

// Spec: release / YAML outside the subset
func TestExampleYAMLOutsideSubset(t *testing.T) {
	t.Parallel()
	p := checkExamplePipelines("testdata/examples/pipelines", readCIYML(t))
	if !hasProblem(p, "bad/.gitlab-ci.yml:1", "anchors") || !hasProblem(p, "bad/.gitlab-ci.yml:6", "anchors") {
		t.Fatalf("problems: %q", p)
	}
}

// checkExampleVersions checks that the examples in dir name one IdPify
// release, never latest, and that release archive names follow the release
// naming (idpify_<version>_<os>_<arch>.tar.gz, .zip for windows).
func checkExampleVersions(dir string) []string {
	type ref struct {
		where, version string
	}
	var refs []ref
	var problems []string
	err := filepath.WalkDir(dir, func(path string, d os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() && d.Name() == "node_modules" {
			return filepath.SkipDir
		}
		if d.IsDir() || d.Name() == "package-lock.json" {
			return nil
		}
		b, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		for i, line := range strings.Split(string(b), "\n") {
			where := fmt.Sprintf("%s:%d", path, i+1)
			for _, m := range imageRE.FindAllStringSubmatch(line, -1) {
				v := m[1]
				if v == "" {
					v = "latest"
				}
				refs = append(refs, ref{where, v})
			}
			for _, re := range []*regexp.Regexp{downloadRE, versionVarRE, goInstallRE} {
				for _, m := range re.FindAllStringSubmatch(line, -1) {
					refs = append(refs, ref{where, m[1]})
				}
			}
			if strings.Contains(line, "mortenskou/idpify/releases/latest") {
				refs = append(refs, ref{where, "latest"})
			}
			for _, m := range archiveRE.FindAllStringSubmatch(line, -1) {
				if !archiveNameRE.MatchString(m[0]) {
					problems = append(problems, fmt.Sprintf("%s: archive %s does not follow the release naming; want idpify_<version>_<os>_<arch>.tar.gz (.zip for windows), such as idpify_1.0.0_linux_amd64.tar.gz", where, m[0]))
					continue
				}
				if v := archiveNameRE.FindStringSubmatch(m[0])[1]; !strings.HasPrefix(v, "$") {
					refs = append(refs, ref{where, v})
				}
			}
		}
		return nil
	})
	if err != nil {
		problems = append(problems, err.Error())
	}
	versions := map[string]bool{}
	for _, r := range refs {
		if strings.HasPrefix(r.version, "$") {
			continue // a variable, set from a pinned value elsewhere
		}
		versions[r.version] = true
		if r.version == "latest" {
			problems = append(problems, fmt.Sprintf("%s: IdPify version latest; pin a release such as 1.0.0, so a copied example does not change", r.where))
		} else if !semverRE.MatchString(r.version) {
			problems = append(problems, fmt.Sprintf("%s: IdPify version %s is not a release version such as 1.0.0", r.where, r.version))
		}
	}
	if len(versions) > 1 {
		for _, r := range refs {
			if !strings.HasPrefix(r.version, "$") {
				problems = append(problems, fmt.Sprintf("%s: IdPify version %s; the examples name %d different versions, and must all name the same", r.where, r.version, len(versions)))
			}
		}
	}
	return problems
}

var (
	// The image, with its tag (none means latest).
	imageRE = regexp.MustCompile(`ghcr\.io/mortenskou/idpify(?::([0-9A-Za-z][0-9A-Za-z._-]*))?`)
	// A release download URL, a version variable, go install.
	downloadRE   = regexp.MustCompile(`mortenskou/idpify/releases/download/v([^/"'\s]+)`)
	versionVarRE = regexp.MustCompile(`IDPIFY_VERSION[=:]\s*["']?([0-9A-Za-z][0-9A-Za-z._-]*)`)
	goInstallRE  = regexp.MustCompile(`github\.com/mortenskou/idpify@v?([0-9A-Za-z][0-9A-Za-z._-]*)`)
	// Anything that looks like an IdPify archive, and the release naming.
	archiveRE     = regexp.MustCompile(`idpify[_.-][A-Za-z0-9_.${}-]*?\.(?:tar\.gz|zip)`)
	archiveNameRE = regexp.MustCompile(`^idpify_(\$\{?[A-Za-z_]+\}?|[0-9]+\.[0-9]+\.[0-9]+(?:-[0-9A-Za-z.]+)?)_(?:linux|darwin|windows|\$\{?[A-Za-z_]+\}?)_(?:amd64|arm64|\$\{?[A-Za-z_]+\}?)\.(?:tar\.gz|zip)$`)
	semverRE      = regexp.MustCompile(`^[0-9]+\.[0-9]+\.[0-9]+(?:-[0-9A-Za-z.]+)?$`)
)

// Spec: release / Consistent version
func TestExampleVersionPinned(t *testing.T) {
	t.Parallel()
	if p := checkExampleVersions(examplesDir); len(p) != 0 {
		t.Fatalf("example versions:\n%s", strings.Join(p, "\n"))
	}
	if p := checkExampleVersions("testdata/examples/versions/ok"); len(p) != 0 {
		t.Fatalf("fixture: %q", p)
	}
}

// Spec: release / Latest or mixed versions
func TestExampleVersionMixed(t *testing.T) {
	t.Parallel()
	p := checkExampleVersions("testdata/examples/versions/mixed")
	for _, want := range [][]string{{"a/compose.yaml", "latest"}, {"b/run.sh", "1.0.0"}, {"c/README.md", "1.0.1"}} {
		if !hasProblem(p, want...) {
			t.Fatalf("no problem with %q: %q", want, p)
		}
	}
}

// Spec: release / Wrong archive name
func TestExampleVersionArchiveName(t *testing.T) {
	t.Parallel()
	p := checkExampleVersions("testdata/examples/versions/badname")
	if !hasProblem(p, "one/run.sh:3", "idpify-linux-amd64.tar.gz", "idpify_1.0.0_linux_amd64.tar.gz") {
		t.Fatalf("problems: %q", p)
	}
}

// checkExampleHygiene checks that the examples in dir hold no private key,
// no home-directory path and no e-mail address outside the reserved example
// domains, and that their configurations take secret-like settings from
// environment variables.
func checkExampleHygiene(dir string) []string {
	var problems []string
	err := filepath.WalkDir(dir, func(path string, d os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() && d.Name() == "node_modules" {
			return filepath.SkipDir
		}
		if d.IsDir() {
			return nil
		}
		b, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		for i, line := range strings.Split(string(b), "\n") {
			where := fmt.Sprintf("%s:%d", path, i+1)
			if privateKeyRE.MatchString(line) {
				problems = append(problems, fmt.Sprintf("%s: a private key; make keys when the example runs, never commit them", where))
			}
			if m := homePathRE.FindString(line); m != "" {
				problems = append(problems, fmt.Sprintf("%s: a home-directory path (%s); use a path relative to the example or a temporary folder", where, m))
			}
			for _, m := range emailRE.FindAllStringSubmatch(line, -1) {
				if !exampleDomain(strings.ToLower(m[1])) {
					problems = append(problems, fmt.Sprintf("%s: e-mail address %s; use example.test, example.com or example.org", where, m[0]))
				}
			}
		}
		return nil
	})
	if err != nil {
		problems = append(problems, err.Error())
	}
	names, _ := exampleDirs(dir)
	for _, n := range names {
		configs, err := exampleConfigs(filepath.Join(dir, n))
		if err != nil {
			problems = append(problems, err.Error())
			continue
		}
		for _, f := range slices.Sorted(maps.Keys(configs)) {
			var c any
			if json.Unmarshal(configs[f], &c) != nil {
				continue // reported by the configuration check
			}
			for _, setting := range literalSecrets(c, "") {
				problems = append(problems, fmt.Sprintf("%s: %s is a literal value; take it from an environment variable with ${NAME}", f, setting))
			}
		}
	}
	return problems
}

var (
	privateKeyRE = regexp.MustCompile(`-----BEGIN [A-Z ]*PRIVATE KEY-----`)
	homePathRE   = regexp.MustCompile(`(?:/home/|/Users/|[Cc]:[\\/]Users[\\/])[^\s"']*`)
	emailRE      = regexp.MustCompile(`[A-Za-z0-9._%+-]+@([A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)*\.[A-Za-z]{2,})\b`)
)

// exampleDomain reports whether an e-mail domain may appear in the
// examples: the reserved example domains, and the service account in
// Google's public key URLs.
func exampleDomain(d string) bool {
	for _, ok := range []string{"example.test", "example.com", "example.org"} {
		if d == ok || strings.HasSuffix(d, "."+ok) {
			return true
		}
	}
	return d == "system.gserviceaccount.com"
}

// secretSettings are the configuration settings that must come from the
// environment, by path ([] for every list item).
var secretSettings = []string{
	"admin.password", "clients[].client_secret", "test_mode.api_key",
	"provisioning[].token", "registration.initial_access_token", "signing.key",
}

// literalSecrets returns the secret-like settings in a configuration tree
// whose value is not a single ${NAME} reference.
func literalSecrets(v any, path string) []string {
	var out []string
	switch v := v.(type) {
	case map[string]any:
		for _, k := range slices.Sorted(maps.Keys(v)) {
			p := k
			if path != "" {
				p = path + "." + k
			}
			out = append(out, literalSecrets(v[k], p)...)
		}
	case []any:
		for i, e := range v {
			for _, s := range literalSecrets(e, path+"[]") {
				out = append(out, strings.Replace(s, path+"[]", fmt.Sprintf("%s[%d]", path, i), 1))
			}
		}
	case string:
		if slices.Contains(secretSettings, path) && v != "" && !wholeEnvRefRE.MatchString(v) {
			out = append(out, path)
		}
	}
	return out
}

var wholeEnvRefRE = regexp.MustCompile(`^\$\{[A-Za-z_][A-Za-z0-9_]*\}$`)

// writeFiles writes name → content files under dir.
func writeFiles(t *testing.T, dir string, files map[string]string) {
	t.Helper()
	for name, content := range files {
		p := filepath.Join(dir, name)
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
}

// Spec: release / Clean examples
func TestExampleHygiene(t *testing.T) {
	t.Parallel()
	if p := checkExampleHygiene(examplesDir); len(p) != 0 {
		t.Fatalf("example hygiene:\n%s", strings.Join(p, "\n"))
	}
	dir := t.TempDir()
	writeFiles(t, dir, map[string]string{
		"clean/config.json": `{"issuer": "http://localhost:8080", "admin": {"username": "admin", "password": "${IDP_ADMIN_PASSWORD}"},
  "clients": [{"client_id": "app", "client_secret": "${IDP_CLIENT_SECRET}"}], "test_mode": {"api_key": "${IDP_TEST_API_KEY}"}}`,
		"clean/example.env": "IDP_ADMIN_PASSWORD=test-only-admin-password\n",
		"clean/README.md":   "Mail alice@example.test or bob@sub.example.com. Keys: https://idp/robot/v1/metadata/x509/securetoken@system.gserviceaccount.com\n",
	})
	if p := checkExampleHygiene(dir); len(p) != 0 {
		t.Fatalf("clean fixture: %q", p)
	}
}

// Spec: release / Private key or personal path
func TestExampleHygieneKeyAndPath(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	// Built here rather than committed, so the repository holds neither.
	writeFiles(t, dir, map[string]string{
		"keyed/tls.key":    "\n-----BEGIN " + "PRIVATE KEY-----\nAAAA\n-----END " + "PRIVATE KEY-----\n",
		"pathed/run.sh":    "#!/bin/sh\nset -eu\n\ncd " + "/home" + "/someone/src/app\n",
		"mailed/README.md": "Ask " + "someone@" + "gmail.com.\n",
	})
	p := checkExampleHygiene(dir)
	for _, want := range [][]string{{"keyed/tls.key:2", "private key"}, {"pathed/run.sh:4", "home"}, {"mailed/README.md:1", "gmail.com"}} {
		if !hasProblem(p, want...) {
			t.Fatalf("no problem with %q: %q", want, p)
		}
	}
}

// Spec: release / Literal secret
func TestExampleHygieneLiteralSecret(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	writeFiles(t, dir, map[string]string{
		"literal/config.json": `{"issuer": "http://localhost:8080", "admin": {"username": "admin", "password": "${IDP_ADMIN_PASSWORD}"},
  "clients": [{"client_id": "app", "client_secret": "app-secret"}]}`,
	})
	p := checkExampleHygiene(dir)
	if !hasProblem(p, "literal/config.json", "clients[0].client_secret") || len(p) != 1 {
		t.Fatalf("problems: %q", p)
	}
}

// checkExampleDependencies checks the dependency files of the examples in
// dir: every requirements.txt package pinned with == and a hash, every
// package.json dependency an exact version with a package-lock.json next
// to it.
func checkExampleDependencies(dir string) []string {
	var problems []string
	err := filepath.WalkDir(dir, func(path string, d os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() && d.Name() == "node_modules" {
			return filepath.SkipDir
		}
		if d.IsDir() {
			return nil
		}
		switch d.Name() {
		case "requirements.txt":
			b, err := os.ReadFile(path)
			if err != nil {
				return err
			}
			text := strings.ReplaceAll(string(b), "\\\n", " ")
			for _, l := range strings.Split(text, "\n") {
				l = strings.TrimSpace(stripComment(l))
				if l == "" || strings.HasPrefix(l, "-") {
					continue
				}
				req := strings.Fields(l)[0]
				if !pinnedReqRE.MatchString(req) {
					problems = append(problems, fmt.Sprintf("%s: %s is not pinned to one version with ==", path, req))
				}
				if !strings.Contains(l, "--hash=sha256:") {
					problems = append(problems, fmt.Sprintf("%s: %s has no --hash=sha256: (pip install --require-hashes needs one for every package)", path, req))
				}
			}
		case "package.json":
			b, err := os.ReadFile(path)
			if err != nil {
				return err
			}
			var pkg map[string]json.RawMessage
			if err := json.Unmarshal(b, &pkg); err != nil {
				problems = append(problems, fmt.Sprintf("%s: %v", path, err))
				return nil
			}
			for _, field := range []string{"dependencies", "devDependencies", "optionalDependencies"} {
				var deps map[string]string
				if raw, ok := pkg[field]; ok {
					if err := json.Unmarshal(raw, &deps); err != nil {
						problems = append(problems, fmt.Sprintf("%s: %s: %v", path, field, err))
					}
				}
				for _, name := range slices.Sorted(maps.Keys(deps)) {
					if !semverRE.MatchString(deps[name]) {
						problems = append(problems, fmt.Sprintf("%s: %s %q is not an exact version", path, name, deps[name]))
					}
				}
			}
			if _, err := os.Stat(filepath.Join(filepath.Dir(path), "package-lock.json")); err != nil {
				problems = append(problems, fmt.Sprintf("%s: no package-lock.json next to it (npm ci needs one)", path))
			}
		}
		return nil
	})
	if err != nil {
		problems = append(problems, err.Error())
	}
	return problems
}

// pinnedReqRE is a requirement pinned to one version: name[extras]==version.
var pinnedReqRE = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]*(\[[A-Za-z0-9._,-]+\])?==[0-9][0-9A-Za-z.+!-]*$`)

// Spec: release / Pinned dependencies
func TestExampleDependenciesPinned(t *testing.T) {
	t.Parallel()
	if p := checkExampleDependencies(examplesDir); len(p) != 0 {
		t.Fatalf("example dependencies:\n%s", strings.Join(p, "\n"))
	}
	if p := checkExampleDependencies("testdata/examples/deps"); hasProblem(p, "deps/good") {
		t.Fatalf("good fixture: %q", p)
	}
	b, err := os.ReadFile("go.mod")
	if err != nil {
		t.Fatal(err)
	}
	if req := requiredModules(string(b)); len(req) != 0 {
		t.Fatalf("go.mod requires %v", req)
	}
}

// Spec: release / Unpinned package
func TestExampleDependenciesUnpinned(t *testing.T) {
	t.Parallel()
	p := checkExampleDependencies("testdata/examples/deps")
	for _, want := range [][]string{
		{"loose/requirements.txt", "msal>=1.0"},
		{"loose/requirements.txt", "requests==2.32.0", "hash"},
		{"loose/package.json", "example-pkg", "^1.0.0"},
		{"loose/package.json", "package-lock.json"},
	} {
		if !hasProblem(p, want...) {
			t.Fatalf("no problem with %q: %q", want, p)
		}
	}
}

// checkReadmeExamples checks a README text: an "Examples" section that
// links the examples index, and every link into the examples folder
// naming an example that exists in dir.
func checkReadmeExamples(readme, dir string) []string {
	var problems []string
	section, indexLinked := false, false
	for _, l := range strings.Split(readme, "\n") {
		if strings.HasPrefix(l, "## ") {
			section = strings.TrimSpace(strings.TrimPrefix(l, "## ")) == "Examples"
			continue
		}
		if section && readmeIndexLinkRE.MatchString(l) {
			indexLinked = true
		}
	}
	if !indexLinked {
		problems = append(problems, "README.md: no Examples section that links examples/ (the examples index)")
	}
	for _, m := range readmeExampleLinkRE.FindAllStringSubmatch(readme, -1) {
		name := m[1]
		if name == "README.md" {
			continue
		}
		if fi, err := os.Stat(filepath.Join(dir, name)); err != nil || !fi.IsDir() {
			problems = append(problems, fmt.Sprintf("README.md: the link %s names no example in %s/", m[0][2:len(m[0])-1], dir))
		}
	}
	return problems
}

var (
	// A link to the examples index: examples/ or examples/README.md.
	readmeIndexLinkRE = regexp.MustCompile(`\]\(examples/(?:README\.md)?(?:#[^)]*)?\)`)
	// A link into the examples folder, with its first path element.
	readmeExampleLinkRE = regexp.MustCompile(`\]\(examples/([^/)#]+)[^)]*\)`)
)

// Spec: release / Links resolve (examples)
func TestReadmeLinksExamples(t *testing.T) {
	t.Parallel()
	b, err := os.ReadFile("README.md")
	if err != nil {
		t.Fatal(err)
	}
	p := checkReadmeExamples(string(b), examplesDir)
	pages, err := filepath.Glob(filepath.Join("docs", "*.md"))
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range pages {
		b, err := os.ReadFile(name)
		if err != nil {
			t.Fatal(err)
		}
		p = append(p, checkDocsExamples(filepath.ToSlash(name), string(b), examplesDir)...)
	}
	if len(p) != 0 {
		t.Fatalf("README and docs links:\n%s", strings.Join(p, "\n"))
	}
}

// Spec: release / Broken link
func TestReadmeBrokenExampleLink(t *testing.T) {
	t.Parallel()
	readme := "# IdPify\n\n## Quick start\n\nExample: [`examples/no-such-example`](examples/no-such-example/) and [ci-shell](examples/ci-shell).\n"
	p := checkReadmeExamples(readme, examplesDir)
	if !hasProblem(p, "examples/no-such-example") || !hasProblem(p, "Examples section") {
		t.Fatalf("problems: %q", p)
	}
	if hasProblem(p, "examples/ci-shell") {
		t.Fatalf("an existing example is reported: %q", p)
	}
}

// Spec: release / Broken link in a docs page
func TestDocsPageBrokenExampleLink(t *testing.T) {
	t.Parallel()
	page := "# Quick starts\n\nExample: [`examples/no-such-example`](../examples/no-such-example/) and [ci-shell](../examples/ci-shell/).\n"
	p := checkDocsExamples("docs/quick-starts.md", page, examplesDir)
	if !hasProblem(p, "docs/quick-starts.md", "../examples/no-such-example/") {
		t.Fatalf("problems: %q", p)
	}
	if hasProblem(p, "examples/ci-shell") {
		t.Fatalf("an existing example is reported: %q", p)
	}
}

// checkDocsExamples checks a page under docs/: every link into the
// examples folder names an example that exists in dir.
func checkDocsExamples(name, page, dir string) []string {
	var problems []string
	for _, m := range docsExampleLinkRE.FindAllStringSubmatch(page, -1) {
		if m[1] == "README.md" {
			continue
		}
		if fi, err := os.Stat(filepath.Join(dir, m[1])); err != nil || !fi.IsDir() {
			problems = append(problems, fmt.Sprintf("%s: the link %s names no example in %s/", name, m[0][2:len(m[0])-1], dir))
		}
	}
	return problems
}

// A link from a page under docs/ into the examples folder, with its first
// path element.
var docsExampleLinkRE = regexp.MustCompile(`\]\(\.\./examples/([^/)#]+)[^)]*\)`)

// dependabotDirs returns, per package ecosystem, the directories each of
// its update rules in .github/dependabot.yml names (directory or
// directories), one list per rule.
func dependabotDirs(text string) map[string][][]string {
	out := map[string][][]string{}
	eco, inDirs := "", false
	for _, l := range strings.Split(text, "\n") {
		t := strings.TrimSpace(stripComment(l))
		switch {
		case strings.HasPrefix(t, "- package-ecosystem:"):
			eco = strings.TrimSpace(strings.TrimPrefix(t, "- package-ecosystem:"))
			out[eco] = append(out[eco], nil)
			inDirs = false
		case eco == "":
		case strings.HasPrefix(t, "directory:"):
			r := out[eco]
			r[len(r)-1] = append(r[len(r)-1], strings.TrimSpace(strings.TrimPrefix(t, "directory:")))
			inDirs = false
		case t == "directories:":
			inDirs = true
		case inDirs && strings.HasPrefix(t, "- "):
			r := out[eco]
			r[len(r)-1] = append(r[len(r)-1], strings.TrimSpace(strings.TrimPrefix(t, "- ")))
		case t != "":
			inDirs = false
		}
	}
	return out
}

// Every example with pinned Python packages is named in exactly one of
// Dependabot's pip rules, so a rule can hold an example's own ignore (the
// Firebase example's httpx) without a glob hiding a forgotten example.
func TestDependabotPipExamples(t *testing.T) {
	t.Parallel()
	b, err := os.ReadFile(".github/dependabot.yml")
	if err != nil {
		t.Fatal(err)
	}
	count := map[string]int{}
	for _, rule := range dependabotDirs(string(b))["pip"] {
		for _, d := range rule {
			count[d]++
		}
	}
	reqs, _ := filepath.Glob(filepath.Join(examplesDir, "*", "requirements.txt"))
	if len(reqs) == 0 {
		t.Fatal("no example has a requirements.txt")
	}
	for _, r := range reqs {
		dir := "/" + filepath.ToSlash(filepath.Dir(r))
		if count[dir] != 1 {
			t.Errorf("%s is named in %d pip rules of .github/dependabot.yml, want 1", dir, count[dir])
		}
	}
	if count["/tools/crosscheck"] != 1 {
		t.Errorf("/tools/crosscheck is named in %d pip rules, want 1", count["/tools/crosscheck"])
	}
	// The parser reads the other rules too.
	if d := dependabotDirs(string(b)); len(d["npm"]) != 1 || !slices.Contains(d["npm"][0], "/examples/*") {
		t.Errorf("npm rules read as %v", d["npm"])
	}
}
