// Command idpify is a lightweight OIDC + SAML identity provider for
// end-to-end testing, with password, TOTP and passkey (WebAuthn) login and an
// admin web UI. It uses only the Go standard library.
package main

import (
	"cmp"
	"context"
	"crypto/tls"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"path/filepath"
	"runtime/debug"
	"strings"
	"syscall"
	"time"

	"github.com/mortenskou/idpify/internal/config"
	"github.com/mortenskou/idpify/internal/server"
)

var version = "dev"

// configEnv is the environment variable that holds the whole configuration,
// instead of a file.
const configEnv = "IDPIFY_CONFIG"

// resolveVersion picks the version to report: one injected with -ldflags,
// else the module version Go recorded (set by go install ...@vX.Y.Z), else
// "dev".
func resolveVersion(injected string, info *debug.BuildInfo, ok bool) string {
	if injected != "" && injected != "dev" {
		return injected
	}
	if ok && info != nil && info.Main.Version != "" && info.Main.Version != "(devel)" {
		return strings.TrimPrefix(info.Main.Version, "v")
	}
	return "dev"
}

func main() {
	code := run(os.Args[1:], os.Stdout, os.Stderr, nil)
	exitPause(code, ownConsole(), os.Stdin, os.Stderr)
	os.Exit(code)
}

// environment is what the program reads from its process besides the
// arguments, so tests can give each run its own: environment variables and
// the working directory ("" for the process's own).
type environment struct {
	lookupEnv func(string) (string, bool)
	dir       string
	// listen opens the listener for the configured address; nil is a
	// TCP listener. Tests pass listeners they opened beforehand, so no
	// other test can take the port in between.
	listen func(addr string) (net.Listener, error)
}

// run is the program without the process exit, so tests can drive it. It
// returns the exit code. The server stops when stop receives a value; a nil
// stop means SIGINT / SIGTERM.
func run(args []string, stdout, stderr io.Writer, stop <-chan os.Signal) int {
	return runIn(environment{lookupEnv: os.LookupEnv}, args, stdout, stderr, stop)
}

// runIn is run in the given environment.
func runIn(env environment, args []string, stdout, stderr io.Writer, stop <-chan os.Signal) int {
	fs := flag.NewFlagSet("idpify", flag.ContinueOnError)
	fs.SetOutput(stderr)
	cfgPath := fs.String("config", "config.json", "path to the JSON config file")
	showVersion := fs.Bool("version", false, "print version and exit")
	logLevel := fs.String("log-level", "", "log level: debug, info, warn or error (overrides IDPIFY_LOG_LEVEL and log.level)")
	logFormat := fs.String("log-format", "", "log format: text or json (overrides IDPIFY_LOG_FORMAT and log.format)")
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	info, ok := debug.ReadBuildInfo()
	ver := resolveVersion(version, info, ok)
	if *showVersion {
		fmt.Fprintln(stdout, "idpify", ver)
		return 0
	}

	for _, f := range []struct {
		name, v  string
		accepted []string
	}{{"-log-level", *logLevel, config.LogLevels}, {"-log-format", *logFormat, config.LogFormats}} {
		if err := config.CheckLogValue(f.name, f.v, f.accepted); err != nil {
			fmt.Fprintln(stderr, err)
			return 2
		}
	}
	// A flag wins over its variable, which wins over the file.
	ls := logSettings{level: *logLevel, format: *logFormat}
	log := ls.logger(stderr)
	for _, v := range []struct {
		name     string
		dst      *string
		accepted []string
	}{{"IDPIFY_LOG_LEVEL", &ls.level, config.LogLevels}, {"IDPIFY_LOG_FORMAT", &ls.format, config.LogFormats}} {
		val, _ := env.lookupEnv(v.name)
		if err := config.CheckLogValue(v.name, val, v.accepted); err != nil {
			log.Error("config", "err", err)
			return 1
		}
		if *v.dst == "" {
			*v.dst = val
		}
	}
	log = ls.logger(stderr)
	given := false
	fs.Visit(func(f *flag.Flag) { given = given || f.Name == "config" })
	cfg, source, err := loadConfig(env, *cfgPath, given, log)
	if err != nil {
		log.Error("config", "err", err)
		return 1
	}
	ls.level, ls.format = cmp.Or(ls.level, cfg.Log.Level), cmp.Or(ls.format, cfg.Log.Format)
	log = ls.logger(stderr)
	srv, err := server.New(cfg, log)
	if err != nil {
		log.Error("startup", "err", err)
		return 1
	}

	hs := &http.Server{
		Addr:              cfg.Listen,
		Handler:           srv.Handler(),
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       30 * time.Second,
		WriteTimeout:      30 * time.Second,
		IdleTimeout:       120 * time.Second,
	}

	useTLS := cfg.TLS.Cert != "" || cfg.TLS.SelfSigned
	if useTLS {
		hs.TLSConfig = server.TLSConfig(cfg)
	}
	if cfg.TLS.SelfSigned && cfg.TLS.Cert == "" {
		u, _ := url.Parse(cfg.Issuer)
		dir := cfg.DataDir
		if cfg.InMemory {
			dir = ""
		}
		cert, err := server.SelfSignedTLS(dir, u.Hostname())
		if err != nil {
			log.Error("tls", "err", err)
			return 1
		}
		hs.TLSConfig.Certificates = []tls.Certificate{cert}
	}

	if stop == nil {
		ch := make(chan os.Signal, 1)
		signal.Notify(ch, os.Interrupt, syscall.SIGTERM)
		defer signal.Stop(ch)
		stop = ch
	}

	failed := make(chan error, 1)
	go func() {
		log.Info("idpify listening", "version", ver, "addr", cfg.Listen, "issuer", cfg.Issuer, "admin", cfg.Issuer+"/admin", "profile", cfg.Profile(), "config", source)
		listen := env.listen
		if listen == nil {
			listen = func(addr string) (net.Listener, error) { return net.Listen("tcp", addr) }
		}
		ln, err := listen(cfg.Listen)
		switch {
		case err != nil:
		case useTLS:
			err = hs.ServeTLS(ln, cfg.TLS.Cert, cfg.TLS.Key)
		default:
			err = hs.Serve(ln)
		}
		if err != nil && !errors.Is(err, http.ErrServerClosed) {
			failed <- err
		}
	}()

	select {
	case err := <-failed:
		log.Error("server", "err", err)
		srv.Close()
		return 1
	case <-stop:
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	srv.Stopping()
	_ = hs.Shutdown(ctx)
	// After Shutdown no request is running, so the sessions saved now are
	// the final ones.
	srv.Close()
	log.Info("stopped")
	return 0
}

// loadConfig reads the configuration from its one source: the file named by
// -config when the flag is given, else IDPIFY_CONFIG when it is set, else
// config.json in the working directory. It returns the configuration and the
// source's name for the log. Errors name the source and settings, never the
// content.
func loadConfig(env environment, path string, given bool, log *slog.Logger) (*config.Config, string, error) {
	if env.dir != "" && !filepath.IsAbs(path) {
		path = filepath.Join(env.dir, path)
	}
	text, set := env.lookupEnv(configEnv)
	switch {
	case set && strings.TrimSpace(text) == "":
		// An unresolved CI variable often becomes an empty string; falling
		// back to a file would hide that.
		return nil, "", fmt.Errorf("%s is set but empty; set it to the JSON configuration, or unset it to read a file", configEnv)
	case set && given:
		return nil, "", fmt.Errorf("both -config and %s are given; use one of them", configEnv)
	case set:
		if _, err := os.Stat(path); err == nil {
			log.Warn("config.json is ignored because "+configEnv+" is set", "file", path)
		}
		cfg, err := config.Parse(configEnv, []byte(text))
		return cfg, configEnv, err
	}
	cfg, err := config.Load(path)
	if err != nil && !given && errors.Is(err, os.ErrNotExist) {
		return nil, "", fmt.Errorf("no configuration: %s not found; pass -config with a file or set %s to the JSON configuration", path, configEnv)
	}
	return cfg, path, err
}

// logSettings are the log's level and format, each "" for the default
// (info, text).
type logSettings struct{ level, format string }

// logger is a logger writing to w with the settings.
func (ls logSettings) logger(w io.Writer) *slog.Logger {
	opts := &slog.HandlerOptions{Level: map[string]slog.Level{"debug": slog.LevelDebug, "warn": slog.LevelWarn, "error": slog.LevelError}[ls.level]}
	if ls.format == "json" {
		return slog.New(slog.NewJSONHandler(w, opts))
	}
	return slog.New(slog.NewTextHandler(w, opts))
}
