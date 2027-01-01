package main

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"runtime/debug"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/mortenskou/idpify/internal/server"
)

// syncBuf is a bytes.Buffer safe for the server's logging goroutines.
type syncBuf struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (s *syncBuf) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.Write(p)
}

func (s *syncBuf) String() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.String()
}

// freeAddr returns a loopback address that was free a moment ago.
func freeAddr(t *testing.T) string {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := l.Addr().String()
	held.Store(addr, l)
	t.Cleanup(func() {
		if v, ok := held.LoadAndDelete(addr); ok {
			v.(net.Listener).Close()
		}
	})
	return addr
}

// held are the listeners freeAddr opened, by address, until a server the
// test starts takes its own (heldListen). Holding the port from the start
// keeps parallel tests from binding it in between (IDPIFY-43). Each test
// has its own addresses, so the tests share no entry.
var held sync.Map

// heldListen is the test environment's listen: the listener freeAddr
// holds for addr, else a new one.
func heldListen(addr string) (net.Listener, error) {
	if v, ok := held.LoadAndDelete(addr); ok {
		return v.(net.Listener), nil
	}
	return net.Listen("tcp", addr)
}

// testEnv is the process environment with heldListen.
func testEnv() environment {
	return environment{lookupEnv: os.LookupEnv, listen: heldListen}
}

// TestFreeAddrHeld reproduces IDPIFY-43: an address freeAddr hands out
// must stay taken until the test's server serves on it, or a parallel test
// can bind it first.
func TestFreeAddrHeld(t *testing.T) {
	t.Parallel()
	addr := freeAddr(t)
	if l, err := net.Listen("tcp", addr); err == nil {
		l.Close()
		t.Fatalf("another listener could bind %s, which freeAddr handed out", addr)
	}
}

// writeConfig writes a config file with the given extra top-level JSON
// members and returns its path.
func writeConfig(t *testing.T, issuer, listen, extra string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "config.json")
	raw := fmt.Sprintf(`{"issuer": %q, "listen": %q, "admin": {"username": "admin", "password": "admin-pass"}%s}`, issuer, listen, extra)
	if err := os.WriteFile(path, []byte(raw), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

// exits runs the program to completion and returns its exit code and output.
func exits(t *testing.T, args ...string) (code int, stdout, stderr string) {
	t.Helper()
	var out bytes.Buffer
	var errb syncBuf
	done := make(chan int, 1)
	go func() { done <- runIn(testEnv(), args, &out, &errb, make(chan os.Signal)) }()
	select {
	case code = <-done:
	case <-time.After(20 * time.Second):
		t.Fatalf("run %v did not exit; stderr:\n%s", args, errb.String())
	}
	return code, out.String(), errb.String()
}

// serving starts the program and waits until url answers 200 "ok". The
// returned function stops it and reports the exit code and log output.
func serving(t *testing.T, client *http.Client, url string, stop chan os.Signal, args ...string) func() (int, string) {
	t.Helper()
	var errb syncBuf
	done := make(chan int, 1)
	go func() { done <- runIn(testEnv(), args, io.Discard, &errb, stop) }()
	deadline := time.Now().Add(20 * time.Second)
	for {
		select {
		case code := <-done:
			t.Fatalf("server exited early with %d; stderr:\n%s", code, errb.String())
		default:
		}
		res, err := client.Get(url)
		if err == nil {
			body, _ := io.ReadAll(res.Body)
			res.Body.Close()
			if res.StatusCode != 200 || string(body) != "ok" {
				t.Fatalf("%s: %d %q", url, res.StatusCode, body)
			}
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("server never answered at %s: %v; stderr:\n%s", url, err, errb.String())
		}
		time.Sleep(20 * time.Millisecond)
	}
	return func() (int, string) {
		t.Helper()
		select {
		case code := <-done:
			return code, errb.String()
		case <-time.After(20 * time.Second):
			t.Fatalf("server did not stop; stderr:\n%s", errb.String())
			return -1, ""
		}
	}
}

// Spec: operation / Version and help
// Spec: operation / Unknown flag
func TestVersionAndFlags(t *testing.T) {
	code, out, _ := exits(t, "-version")
	if code != 0 || out != "idpify "+version+"\n" {
		t.Fatalf("-version: %d %q", code, out)
	}
	code, out, errOut := exits(t, "-h")
	if code != 0 || out != "" || !strings.Contains(errOut, "-config") || !strings.Contains(errOut, "-version") {
		t.Fatalf("-h: %d %q %q", code, out, errOut)
	}
	code, _, errOut = exits(t, "-no-such-flag")
	if code != 2 || !strings.Contains(errOut, "no-such-flag") {
		t.Fatalf("unknown flag: %d %q", code, errOut)
	}
}

// Spec: operation / Startup failures
func TestStartupFailures(t *testing.T) {
	// Missing config file.
	code, _, errOut := exits(t, "-config", filepath.Join(t.TempDir(), "nope.json"))
	if code != 1 || !strings.Contains(errOut, "msg=config") {
		t.Fatalf("missing config: %d %q", code, errOut)
	}
	// Invalid config: unknown key, and no admin.
	bad := filepath.Join(t.TempDir(), "config.json")
	os.WriteFile(bad, []byte(`{"isuer": "http://x.test"}`), 0o600)
	code, _, errOut = exits(t, "-config", bad)
	if code != 1 || !strings.Contains(errOut, "isuer") {
		t.Fatalf("unknown key: %d %q", code, errOut)
	}
	os.WriteFile(bad, []byte(`{}`), 0o600)
	code, _, errOut = exits(t, "-config", bad)
	if code != 1 || !strings.Contains(errOut, "admin.username and admin.password are required") {
		t.Fatalf("no admin: %d %q", code, errOut)
	}
	// Spec: operation / Duplicate entries
	// A configuration that lists an entry twice is refused before anything
	// is stored.
	dup := t.TempDir()
	code, _, errOut = exits(t, "-config", writeConfig(t, "http://127.0.0.1:1", "127.0.0.1:0", fmt.Sprintf(
		`, "data_dir": %q, "clients": [{"client_id": "web", "public": true}, {"client_id": "web", "public": true}]`, dup)))
	if code != 1 || !strings.Contains(errOut, "msg=config") || !strings.Contains(errOut, `duplicate client \"web\"`) {
		t.Fatalf("duplicate client: %d %q", code, errOut)
	}
	if entries, _ := os.ReadDir(dup); len(entries) != 0 {
		t.Fatalf("a refused configuration wrote %d files to the data directory", len(entries))
	}
	// The store can't be opened.
	dir := t.TempDir()
	os.WriteFile(filepath.Join(dir, "store.json"), []byte("{not json"), 0o600)
	code, _, errOut = exits(t, "-config", writeConfig(t, "http://127.0.0.1:1", "127.0.0.1:0", fmt.Sprintf(`, "data_dir": %q`, dir)))
	if code != 1 || !strings.Contains(errOut, "msg=startup") {
		t.Fatalf("corrupt store: %d %q", code, errOut)
	}
	// The port is taken.
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	code, _, errOut = exits(t, "-config", writeConfig(t, "http://"+l.Addr().String(), l.Addr().String(), `, "in_memory": true`))
	if code != 1 || !strings.Contains(errOut, "msg=server") {
		t.Fatalf("port in use: %d %q", code, errOut)
	}
	// TLS files that don't exist.
	addr := freeAddr(t)
	code, _, errOut = exits(t, "-config", writeConfig(t, "https://"+addr, addr, `, "in_memory": true, "tls": {"cert": "/nonexistent/cert.pem", "key": "/nonexistent/key.pem"}`))
	if code != 1 || !strings.Contains(errOut, "msg=server") {
		t.Fatalf("missing TLS files: %d %q", code, errOut)
	}
}

// Spec: operation / Serves and stops
func TestServeHTTP(t *testing.T) {
	addr := freeAddr(t)
	stop := make(chan os.Signal, 1)
	wait := serving(t, http.DefaultClient, "http://"+addr+"/healthz", stop, "-config", writeConfig(t, "http://"+addr, addr, `, "in_memory": true`))

	// The real handler is mounted.
	res, err := http.Get("http://" + addr + "/.well-known/openid-configuration")
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(res.Body)
	res.Body.Close()
	if res.StatusCode != 200 || !strings.Contains(string(body), `"issuer":"http://`+addr+`"`) {
		t.Fatalf("discovery: %d %s", res.StatusCode, body)
	}

	stop <- os.Interrupt
	code, logs := wait()
	if code != 0 || !strings.Contains(logs, "idpify listening") || !strings.Contains(logs, "msg=stopped") {
		t.Fatalf("shutdown: %d\n%s", code, logs)
	}
	if _, err := net.DialTimeout("tcp", addr, time.Second); err == nil {
		t.Fatal("still listening after shutdown")
	}
}

func TestServeTLS(t *testing.T) {
	trusting := func(certPath string) *http.Client {
		t.Helper()
		b, err := os.ReadFile(certPath)
		if err != nil {
			t.Fatal(err)
		}
		blk, _ := pem.Decode(b)
		cert, err := x509.ParseCertificate(blk.Bytes)
		if err != nil {
			t.Fatal(err)
		}
		pool := x509.NewCertPool()
		pool.AddCert(cert)
		return &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: pool}}}
	}

	// Self-signed, persisted in the data dir: a client trusting the stored
	// certificate connects with full verification.
	// Spec: operation / Self-signed on disk
	t.Run("self-signed on disk", func(t *testing.T) {
		addr, dir := freeAddr(t), t.TempDir()
		if _, err := server.SelfSignedTLS(dir, "127.0.0.1"); err != nil {
			t.Fatal(err)
		}
		stop := make(chan os.Signal, 1)
		wait := serving(t, trusting(filepath.Join(dir, "tls_cert.pem")), "https://"+addr+"/healthz", stop,
			"-config", writeConfig(t, "https://"+addr, addr, fmt.Sprintf(`, "data_dir": %q, "tls": {"self_signed": true}`, dir)))
		// TLS 1.1 is refused.
		old := &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true, MaxVersion: tls.VersionTLS11}}}
		if _, err := old.Get("https://" + addr + "/healthz"); err == nil {
			t.Fatal("TLS 1.1 accepted")
		}
		stop <- os.Interrupt
		if code, logs := wait(); code != 0 {
			t.Fatalf("exit %d\n%s", code, logs)
		}
	})

	// Self-signed in memory: nothing is written.
	// Spec: operation / Self-signed in memory
	t.Run("self-signed in memory", func(t *testing.T) {
		addr, dir := freeAddr(t), t.TempDir()
		insecure := &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}}}
		stop := make(chan os.Signal, 1)
		wait := serving(t, insecure, "https://"+addr+"/healthz", stop,
			"-config", writeConfig(t, "https://"+addr, addr, fmt.Sprintf(`, "in_memory": true, "data_dir": %q, "tls": {"self_signed": true}`, dir)))
		stop <- os.Interrupt
		if code, logs := wait(); code != 0 {
			t.Fatalf("exit %d\n%s", code, logs)
		}
		if entries, _ := os.ReadDir(dir); len(entries) != 0 {
			t.Fatalf("in-memory start wrote %d files to the data dir", len(entries))
		}
	})

	// Certificate and key files from the config.
	// Spec: operation / Certificate and key files
	t.Run("cert and key files", func(t *testing.T) {
		addr, dir := freeAddr(t), t.TempDir()
		if _, err := server.SelfSignedTLS(dir, "127.0.0.1"); err != nil {
			t.Fatal(err)
		}
		cert, key := filepath.Join(dir, "tls_cert.pem"), filepath.Join(dir, "tls_key.pem")
		stop := make(chan os.Signal, 1)
		wait := serving(t, trusting(cert), "https://"+addr+"/healthz", stop,
			"-config", writeConfig(t, "https://"+addr, addr, fmt.Sprintf(`, "in_memory": true, "tls": {"cert": %q, "key": %q}`, cert, key)))
		stop <- os.Interrupt
		if code, logs := wait(); code != 0 {
			t.Fatalf("exit %d\n%s", code, logs)
		}
	})
}

// With no stop channel the program stops on SIGTERM.
// Spec: operation / Stops on SIGTERM
func TestStopsOnSignal(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("signals can't be sent to the own process on Windows")
	}
	addr := freeAddr(t)
	wait := serving(t, http.DefaultClient, "http://"+addr+"/healthz", nil, "-config", writeConfig(t, "http://"+addr, addr, `, "in_memory": true`))
	self, err := os.FindProcess(os.Getpid())
	if err != nil {
		t.Fatal(err)
	}
	if err := self.Signal(syscall.SIGTERM); err != nil {
		t.Fatal(err)
	}
	if code, logs := wait(); code != 0 || !strings.Contains(logs, "msg=stopped") {
		t.Fatalf("exit %d\n%s", code, logs)
	}
}

func buildInfo(v string) *debug.BuildInfo {
	return &debug.BuildInfo{Main: debug.Module{Path: "github.com/mortenskou/idpify", Version: v}}
}

// Spec: release / Installed from a tag
func TestVersionFromBuildInfo(t *testing.T) {
	if got := resolveVersion("dev", buildInfo("v1.2.0"), true); got != "1.2.0" {
		t.Fatalf("got %q", got)
	}
	if got := resolveVersion("", buildInfo("v1.2.0"), true); got != "1.2.0" {
		t.Fatalf("empty injected: got %q", got)
	}
}

// Spec: release / Injected version wins
func TestInjectedVersionWins(t *testing.T) {
	if got := resolveVersion("1.3.0", buildInfo("v1.2.0"), true); got != "1.3.0" {
		t.Fatalf("got %q", got)
	}
}

// Spec: release / No version information
func TestNoVersionInformation(t *testing.T) {
	for _, c := range []struct {
		info *debug.BuildInfo
		ok   bool
	}{{buildInfo(""), true}, {buildInfo("(devel)"), true}, {nil, false}} {
		if got := resolveVersion("dev", c.info, c.ok); got != "dev" {
			t.Fatalf("%+v: got %q", c.info, got)
		}
	}
}

// Spec: release / Version in the startup log
func TestVersionInStartupLog(t *testing.T) {
	if testing.Short() {
		t.Skip("builds a binary")
	}
	bin := filepath.Join(t.TempDir(), "idpify")
	if out, err := exec.Command("go", "build", "-ldflags", "-X main.version=1.2.3", "-o", bin, ".").CombinedOutput(); err != nil {
		t.Fatalf("go build: %v\n%s", err, out)
	}
	// Another process cannot take a held listener: the OS picks the port.
	cmd := exec.Command(bin, "-config", writeConfig(t, "http://127.0.0.1", "127.0.0.1:0", `, "in_memory": true`))
	var errb syncBuf
	cmd.Stderr = &errb
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() { cmd.Process.Kill(); cmd.Wait() }()
	deadline := time.Now().Add(20 * time.Second)
	for !strings.Contains(errb.String(), "idpify listening") {
		if time.Now().After(deadline) {
			t.Fatalf("no listening line:\n%s", errb.String())
		}
		time.Sleep(20 * time.Millisecond)
	}
	if line := listeningLine(errb.String()); !strings.Contains(line, " version=1.2.3") {
		t.Fatalf("listening line: %s", line)
	}
}

// Spec: release / Unstamped build
func TestUnstampedVersionInStartupLog(t *testing.T) {
	addr := freeAddr(t)
	stop := make(chan os.Signal, 1)
	wait := serving(t, http.DefaultClient, "http://"+addr+"/healthz", stop, "-config", writeConfig(t, "http://"+addr, addr, `, "in_memory": true`))
	stop <- os.Interrupt
	_, logs := wait()
	if line := listeningLine(logs); !strings.Contains(line, " version=dev") {
		t.Fatalf("listening line: %s", line)
	}
}

func listeningLine(logs string) string {
	for _, l := range strings.Split(logs, "\n") {
		if strings.Contains(l, "idpify listening") {
			return l
		}
	}
	return ""
}

func TestProfileInStartupLog(t *testing.T) {
	const tenant = "6f1c2e4a-0b9d-4c3e-8a7f-123456789abc"
	for _, c := range []struct{ name, extra, want string }{
		// Spec: emulation-profiles / Profile in the startup log (all profiles)
		{"new form", `, "emulate": {"profile": "entra", "entra": {"tenant_id": "` + tenant + `"}}`, " profile=entra"},
		// Spec: emulation-profiles / No profile in the startup log
		{"no block", ``, " profile=none"},
		{"earlier form", `, "entra": {"tenant_id": "` + tenant + `"}`, " profile=entra"},
		// Spec: emulation-profiles / Profile in the startup log (Cognito)
		{"cognito", `, "emulate": {"profile": "cognito", "cognito": {"user_pool_id": "us-east-1_Example1"}}`, " profile=cognito"},
		{"okta", `, "emulate": {"profile": "okta"}`, " profile=okta"},
		// Spec: emulation-profiles / Startup log
		{"auth0", `, "emulate": {"profile": "auth0"}`, " profile=auth0"},
		// Spec: emulation-profiles / Keycloak in the startup log
		{"keycloak", `, "emulate": {"profile": "keycloak"}`, " profile=keycloak"},
		{"apple", `, "emulate": {"profile": "apple", "apple": {"team_id": "TEAM123456"}}`, " profile=apple"},
		{"adfs", `, "emulate": {"profile": "adfs"}`, " profile=adfs"},
		{"github", `, "emulate": {"profile": "github"}`, " profile=github"},
		{"b2c", `, "emulate": {"profile": "b2c", "b2c": {"tenant": "contosob2c", "tenant_id": "8a7f1c2e-4a0b-4d9c-8e3a-1234567890ab"}}`, " profile=b2c"},
	} {
		addr := freeAddr(t)
		stop := make(chan os.Signal, 1)
		wait := serving(t, http.DefaultClient, "http://"+addr+"/healthz", stop, "-config", writeConfig(t, "http://"+addr, addr, `, "in_memory": true`+c.extra))
		stop <- os.Interrupt
		_, logs := wait()
		if line := listeningLine(logs); !strings.Contains(line, c.want) {
			t.Errorf("%s: listening line: %s", c.name, line)
		}
	}
}

// envOf returns an environment with only the given variables and dir as the
// working directory.
func envOf(dir string, vars map[string]string) environment {
	return environment{dir: dir, listen: heldListen, lookupEnv: func(name string) (string, bool) {
		v, ok := vars[name]
		return v, ok
	}}
}

// envConfig is a valid in-memory configuration with the given issuer,
// listening on listen.
func envConfig(issuer, listen string) string {
	return fmt.Sprintf(`{"issuer": %q, "listen": %q, "admin": {"username": "admin", "password": "admin-pass"}, "in_memory": true}`, issuer, listen)
}

// exitsIn runs the program in env to completion and returns its exit code
// and log output.
func exitsIn(t *testing.T, env environment, args ...string) (int, string) {
	t.Helper()
	var errb syncBuf
	done := make(chan int, 1)
	go func() { done <- runIn(env, args, io.Discard, &errb, make(chan os.Signal)) }()
	select {
	case code := <-done:
		return code, errb.String()
	case <-time.After(20 * time.Second):
		t.Fatalf("run %v did not exit; stderr:\n%s", args, errb.String())
		return -1, ""
	}
}

// servingIn starts the program in env, waits until addr answers /healthz
// with 200 "ok" and returns the discovery document's issuer. The returned
// function stops the program and reports its exit code and log output.
func servingIn(t *testing.T, env environment, addr string, args ...string) (string, func() (int, string)) {
	t.Helper()
	var errb syncBuf
	stop := make(chan os.Signal, 1)
	done := make(chan int, 1)
	go func() { done <- runIn(env, args, io.Discard, &errb, stop) }()
	deadline := time.Now().Add(20 * time.Second)
	for {
		select {
		case code := <-done:
			t.Fatalf("server exited early with %d; stderr:\n%s", code, errb.String())
		default:
		}
		res, err := http.Get("http://" + addr + "/healthz")
		if err == nil {
			body, _ := io.ReadAll(res.Body)
			res.Body.Close()
			if res.StatusCode != 200 || string(body) != "ok" {
				t.Fatalf("/healthz: %d %q", res.StatusCode, body)
			}
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("server never answered at %s: %v; stderr:\n%s", addr, err, errb.String())
		}
		time.Sleep(20 * time.Millisecond)
	}
	res, err := http.Get("http://" + addr + "/.well-known/openid-configuration")
	if err != nil {
		t.Fatal(err)
	}
	var disco struct {
		Issuer string `json:"issuer"`
	}
	err = json.NewDecoder(res.Body).Decode(&disco)
	res.Body.Close()
	if err != nil {
		t.Fatal(err)
	}
	return disco.Issuer, func() (int, string) {
		t.Helper()
		stop <- os.Interrupt
		select {
		case code := <-done:
			return code, errb.String()
		case <-time.After(20 * time.Second):
			t.Fatalf("server did not stop; stderr:\n%s", errb.String())
			return -1, ""
		}
	}
}

// Spec: operation / Configuration read from the variable
func TestRunConfigFromEnv(t *testing.T) {
	t.Parallel()
	addr := freeAddr(t)
	env := envOf(t.TempDir(), map[string]string{"IDPIFY_CONFIG": envConfig("http://localhost:8080", addr)})
	issuer, stop := servingIn(t, env, addr)
	if issuer != "http://localhost:8080" {
		t.Errorf("issuer %q", issuer)
	}
	if code, logs := stop(); code != 0 {
		t.Fatalf("exit %d:\n%s", code, logs)
	}
}

// writeConfigIn writes body as config.json in dir.
func writeConfigIn(t *testing.T, dir, body string) string {
	t.Helper()
	path := filepath.Join(dir, "config.json")
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

// errorLine returns the first log line at level ERROR.
func errorLine(logs string) string {
	for _, l := range strings.Split(logs, "\n") {
		if strings.Contains(l, "level=ERROR") {
			return l
		}
	}
	return ""
}

// Spec: operation / Both sources given
func TestRunConfigBothSources(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	addr := freeAddr(t)
	other := writeConfig(t, "http://"+addr, addr, `, "in_memory": true`)
	env := envOf(dir, map[string]string{"IDPIFY_CONFIG": envConfig("http://"+addr, addr)})
	// Also with the default's own value: given is given.
	for _, path := range []string{other, "config.json"} {
		code, logs := exitsIn(t, env, "-config", path)
		line := errorLine(logs)
		if code != 1 || !strings.Contains(line, "-config") || !strings.Contains(line, "IDPIFY_CONFIG") || strings.Contains(logs, "idpify listening") {
			t.Errorf("-config %s: exit %d:\n%s", path, code, logs)
		}
	}
}

// Spec: operation / Empty variable
func TestRunConfigEmptyVariable(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	addr := freeAddr(t)
	writeConfigIn(t, dir, envConfig("http://"+addr, addr))
	for _, value := range []string{"", " \n\t"} {
		code, logs := exitsIn(t, envOf(dir, map[string]string{"IDPIFY_CONFIG": value}))
		if code != 1 || !strings.Contains(errorLine(logs), "IDPIFY_CONFIG is set but empty") {
			t.Errorf("%q: exit %d:\n%s", value, code, logs)
		}
	}
}

// Spec: operation / Neither source
func TestRunConfigNeitherSource(t *testing.T) {
	t.Parallel()
	code, logs := exitsIn(t, envOf(t.TempDir(), nil))
	line := errorLine(logs)
	if code != 1 || !strings.Contains(line, "-config") || !strings.Contains(line, "IDPIFY_CONFIG") {
		t.Fatalf("exit %d:\n%s", code, logs)
	}
}

// Spec: operation / Default file without the variable
func TestRunDefaultConfigFile(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	addr := freeAddr(t)
	writeConfigIn(t, dir, envConfig("http://file.test", addr))
	issuer, stop := servingIn(t, envOf(dir, nil), addr)
	if issuer != "http://file.test" {
		t.Errorf("issuer %q", issuer)
	}
	if code, logs := stop(); code != 0 {
		t.Fatalf("exit %d:\n%s", code, logs)
	}
}

// Spec: operation / Variable wins over the default file
func TestRunConfigVariableWinsOverFile(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	addr := freeAddr(t)
	writeConfigIn(t, dir, envConfig("http://file.test", addr))
	env := envOf(dir, map[string]string{"IDPIFY_CONFIG": envConfig("http://env.test", addr)})
	issuer, stop := servingIn(t, env, addr)
	if issuer != "http://env.test" {
		t.Errorf("issuer %q", issuer)
	}
	code, logs := stop()
	if code != 0 {
		t.Fatalf("exit %d:\n%s", code, logs)
	}
	var warned bool
	for _, l := range strings.Split(logs, "\n") {
		if strings.Contains(l, "level=WARN") && strings.Contains(l, "config.json") && strings.Contains(l, "ignored") {
			warned = true
		}
	}
	if !warned {
		t.Errorf("no warning that config.json is ignored:\n%s", logs)
	}
}

// Spec: operation / Source in the startup log
func TestRunConfigSourceInLog(t *testing.T) {
	t.Parallel()
	addr := freeAddr(t)
	env := envOf(t.TempDir(), map[string]string{"IDPIFY_CONFIG": envConfig("http://"+addr, addr)})
	_, stop := servingIn(t, env, addr)
	_, logs := stop()
	if line := listeningLine(logs); !strings.Contains(line, " config=IDPIFY_CONFIG") {
		t.Errorf("listening line: %s", line)
	}
	// A file is named by its path.
	addr = freeAddr(t)
	path := writeConfig(t, "http://"+addr, addr, `, "in_memory": true`)
	_, stop = servingIn(t, envOf("", nil), addr, "-config", path)
	_, logs = stop()
	if line := listeningLine(logs); !strings.Contains(line, " config="+path) {
		t.Errorf("listening line: %s", line)
	}
}

// Spec: operation / Secret not in the error
func TestRunConfigNotLogged(t *testing.T) {
	t.Parallel()
	const canary = "s3cret-canary"
	body := `{"issuer": "http://localhost:8080", "admin": {"username": "admin", "password": "` + canary + `-admin"},
		"clients": [{"client_id": "app", "client_secret": "` + canary + `", "redirect_uris": ["http://localhost:3000/cb"]}],
		"tokens": {"session_ttl": "0s"}}`
	dir := t.TempDir()
	file := writeConfigIn(t, dir, body)
	for _, c := range []struct {
		name, source string
		env          environment
		args         []string
	}{
		{"variable", "IDPIFY_CONFIG", envOf(t.TempDir(), map[string]string{"IDPIFY_CONFIG": body}), nil},
		{"file", file, envOf("", nil), []string{"-config", file}},
	} {
		code, logs := exitsIn(t, c.env, c.args...)
		if code != 1 || !strings.Contains(logs, c.source) || !strings.Contains(logs, "session_ttl") || strings.Contains(logs, canary) {
			t.Errorf("%s: exit %d:\n%s", c.name, code, logs)
		}
	}
	// The other kinds of error do not quote the document either.
	for _, bad := range []string{
		`{"isuer": "` + canary + `"}`,
		`{"issuer": "` + canary + `", "admin": {"username": "admin", "password": "` + canary + `"}, "listen": 8080}`,
		`{"admin": {"username": "admin", "password": "` + canary + `"}} trailing`,
		`{"admin": {"username": "admin", "password": "` + canary + `"`,
		`{"admin": {"username": "admin", "password": "` + canary + `", "mfa": "sometimes"}}`,
	} {
		code, logs := exitsIn(t, envOf(t.TempDir(), map[string]string{"IDPIFY_CONFIG": bad}))
		if code != 1 || !strings.Contains(logs, "IDPIFY_CONFIG") || strings.Contains(logs, canary) {
			t.Errorf("%s: exit %d:\n%s", bad, code, logs)
		}
	}
}

// TestClientCertificatesRequested: with tls.client_certificates the
// handshake asks for a certificate, and clients with and without one are
// served.
func TestClientCertificatesRequested(t *testing.T) {
	// Spec: operation / Certificate asked for, not required
	addr := freeAddr(t)
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "client"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	var asked atomic.Bool
	withCert := &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true,
		GetClientCertificate: func(*tls.CertificateRequestInfo) (*tls.Certificate, error) {
			asked.Store(true)
			return &tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}, nil
		}}}}
	stop := make(chan os.Signal, 1)
	wait := serving(t, withCert, "https://"+addr+"/healthz", stop,
		"-config", writeConfig(t, "https://"+addr, addr, `, "in_memory": true, "tls": {"self_signed": true, "client_certificates": true}`))
	if !asked.Load() {
		t.Error("the handshake did not ask for a client certificate")
	}
	without := &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}}}
	res, err := without.Get("https://" + addr + "/healthz")
	if err != nil {
		t.Fatalf("a client without a certificate: %v", err)
	}
	res.Body.Close()
	stop <- os.Interrupt
	if code, logs := wait(); code != 0 {
		t.Fatalf("exit %d\n%s", code, logs)
	}

	// Without the setting nothing is asked.
	addr2 := freeAddr(t)
	asked.Store(false)
	stop2 := make(chan os.Signal, 1)
	wait = serving(t, withCert, "https://"+addr2+"/healthz", stop2,
		"-config", writeConfig(t, "https://"+addr2, addr2, `, "in_memory": true, "tls": {"self_signed": true}`))
	if asked.Load() {
		t.Error("a certificate was asked for without tls.client_certificates")
	}
	stop2 <- os.Interrupt
	wait()
}

// Spec: operation / CA file without certificates
func TestClientCAWithoutCertificates(t *testing.T) {
	ca := filepath.Join(t.TempDir(), "ca.pem")
	os.WriteFile(ca, []byte("no certificates here\n"), 0o600)
	code, _, errOut := exits(t, "-config", writeConfig(t, "https://127.0.0.1:1", "127.0.0.1:0",
		fmt.Sprintf(`, "in_memory": true, "tls": {"self_signed": true, "client_certificates": true, "client_ca": %q}`, ca)))
	if code != 1 || !strings.Contains(errOut, "tls.client_ca") {
		t.Fatalf("CA file without certificates: %d %q", code, errOut)
	}
	code, _, errOut = exits(t, "-config", writeConfig(t, "https://127.0.0.1:1", "127.0.0.1:0",
		fmt.Sprintf(`, "in_memory": true, "tls": {"self_signed": true, "client_certificates": true, "client_ca": %q}`, ca+".missing")))
	if code != 1 || !strings.Contains(errOut, "tls.client_ca") {
		t.Fatalf("missing CA file: %d %q", code, errOut)
	}
}
