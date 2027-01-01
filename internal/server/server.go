// Package server wires the IdP together: login pipeline, OIDC provider,
// SAML IdP, account self-service and the admin web UI.
package server

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/subtle"
	"crypto/x509"
	"embed"
	"encoding/json"
	"fmt"
	"html/template"
	"io/fs"
	"log/slog"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/mortenskou/idpify/internal/config"
	"github.com/mortenskou/idpify/internal/qr"
	"github.com/mortenskou/idpify/internal/store"
	"github.com/mortenskou/idpify/internal/totp"
	"github.com/mortenskou/idpify/internal/webauthn"
)

//go:embed web
var webFS embed.FS

const (
	sessionCookie = "idpify_session"
	flowCookie    = "idpify_flow"
)

// Server is the IdP.
type Server struct {
	cfg   *config.Config
	store *store.Store
	// keySnap is the signing keys (keyrotation.go); keyMu serialises
	// rotations, keyDir is where generated RS256 keys are saved ("" for
	// none) and keyCN the common name of their certificates. algDir is
	// where generated keys of the other algorithms are saved ("" in
	// memory), except those in algConfigured, which come from signing.keys.
	keySnap atomic.Pointer[keySnapshot]
	keyMu   sync.Mutex
	// rotationRetry holds back the rotation schedule after a failure
	// (rotationTick), under keyMu.
	rotationRetry time.Time
	keyDir        string
	keyCN         string
	algDir        string
	algConfigured map[string]bool
	// seedPasswordChanged lists the existing users whose password seeding
	// changed at this start (the admin block, overwrite mode), for
	// applySeedChanges; nil after it. A reset seeds a fresh store, which
	// changes no existing user.
	seedPasswordChanged []string
	// prof is the emulation profile (profile.go), never nil.
	prof *profile
	// surface are the paths of the profile's provider surface
	// (onProviderSurface); set with the routes, read-only after.
	surface map[string]bool
	// oidcIssuer is the issuer in OIDC tokens and discovery: the configured
	// issuer, or the profile's (the Entra tenant issuer). SAML always uses
	// the configured issuer.
	oidcIssuer string
	// samlIssuer is the IdP's SAML entity ID: the configured issuer, or
	// the profile's (samlIssuer hook; Keycloak's realm URL). Every SAML
	// message and the metadata use it.
	samlIssuer string
	rp         webauthn.RP
	tmpl       map[string]*template.Template
	log        *slog.Logger

	sessions *cache[*Session]
	flows    *cache[*Flow]
	pending  *cache[*Pending]
	codes    *cache[*codeGrant]
	refresh  *cache[*refreshGrant]
	logouts  *cache[*logoutState]
	// signOuts are sign-outs waiting on the sign-out picker (accounts.go).
	signOuts *cache[*signOutPick]
	// devices holds device codes (device.go), userCodes the device code
	// for each normalized user code.
	devices   *cache[*deviceGrant]
	userCodes *cache[string]
	// ciba holds CIBA requests by auth_req_id (ciba.go), cibaIDs the
	// auth_req_id for each request's handle.
	ciba    *cache[*cibaRequest]
	cibaIDs *cache[string]
	// assertions holds the jtis of client assertions already used, per
	// client, until the assertion expires (clientauth.go).
	assertions *cache[struct{}]
	// pushed holds pushed authorization requests by request_uri (par.go).
	pushed *cache[*pushedRequest]
	// signInLinks are the test API's one-time browser sign-in links
	// (testsignin.go).
	signInLinks *cache[*signInLink]
	// userinfoClaims are the claims a claims request asked for at userinfo,
	// by access token (tokenKey).
	userinfoClaims *cache[[]string]
	// events are the test API's recorded events; nil without a test API key.
	events *eventLog
	// dpopJTIs holds the jtis of DPoP proofs already used, per key
	// (dpop.go).
	dpopJTIs *cache[struct{}]
	// dpopNonces holds the DPoP nonces issued in the last five minutes.
	dpopNonces *cache[struct{}]
	// opaque holds opaque access tokens (opaque.go).
	opaque *cache[*opaqueGrant]
	// toolkitMFA holds the Identity Toolkit's sign-ins waiting for a
	// second factor, by mfaPendingCredential (firebase_toolkit.go).
	toolkitMFA *cache[*toolkitPending]
	// jwks holds the key sets fetched from clients' jwks_uri (jwksuri.go).
	jwks jwksCache
	// clock is the base of the server's clock (now, realNow), replaced in
	// tests (setClock); nil is time.Now. Background work reads it too,
	// hence atomic.
	clock atomic.Pointer[func() time.Time]
	// clockOffset is the test clock's move (nanoseconds), added by now
	// (testclock.go).
	clockOffset atomic.Int64
	// clientCAs are the CAs of tls.client_ca, which tls_client_auth
	// certificates chain to; nil without the setting.
	clientCAs *x509.CertPool
	// refreshKey keys a profile's refresh-token JWTs (Keycloak's HS512).
	// Nothing verifies them: a grant is found by its token string. Made at
	// start, never published.
	refreshKey []byte

	// bclTimeout bounds each back-channel logout delivery (nanoseconds;
	// tests shorten it), bclTransport is the transport of those requests.
	bclTimeout   atomic.Int64
	bclTransport *http.Transport
	// guardedTransport is bclTransport for the calls to registered
	// clients' URLs: it refuses to connect to a local address
	// (config.LocalAddr) and uses no proxy, so the address it checks is
	// the one it reaches.
	guardedTransport *http.Transport
	// soapTimeout bounds each SAML SOAP logout call (nanoseconds; tests
	// shorten it). Those calls use bclTransport too.
	soapTimeout atomic.Int64
	// scimTimeout bounds each SCIM provisioning request (nanoseconds;
	// tests shorten it); those requests use bclTransport too. scimLog is
	// the provisioning log, scimLocks a mutex per target (scim.go).
	scimTimeout atomic.Int64
	scimLog     *scimLog
	// cycles is the provisioning schedule, cycleMu serialises its ticks
	// (scim_cycles.go).
	cycles    *cycleSchedule
	cycleMu   sync.Mutex
	scimLocks sync.Map

	// sessionsPath is the sessions file, when sessions are persisted.
	sessionsPath string
	persistMu    sync.Mutex
	done         chan struct{}
	closeOnce    sync.Once

	// issuing makes revocations and token grants exclusive: the grants of
	// the token endpoint hold it for reading from taking (or reading) a
	// code or refresh token to storing the new tokens, and every revocation
	// of refresh or opaque tokens holds it for writing while it finds and
	// marks them. So a revocation sees either the old grant or the new
	// tokens, never neither.
	issuing sync.RWMutex

	// hooks are called at points where a test makes a competing request
	// to reproduce a race; all nil outside tests. hookMu guards them.
	hookMu sync.Mutex
	hooks  testHooks
	// outages are the outages in effect (outage.go).
	outages outageList
	// rates are the rate limits in effect (ratelimit.go).
	rates rateLimitList
	// lockout is the accounts' failed-password counts (lockout.go).
	lockout lockoutState
	// snapshots are the saved state snapshots (snapshot.go); reset keeps them.
	// dummyHash is what an unknown username's password is checked against
	// (dummyCheck), made with the configured cost.
	dummyHash string
	snapshots snapshotList
	// stopping is closed when the server begins to stop (Stopping), so
	// requests an outage holds back end.
	stopping     chan struct{}
	stoppingOnce sync.Once

	handler http.Handler
}

// testHooks are the race points tests use (each nil in production).
type testHooks struct {
	// passkeyVerified runs in the passkey step after the assertion was
	// verified, before the attempt is updated.
	passkeyVerified func()
	// beforeTOTPRecord runs after a TOTP code was checked, before its time
	// step is recorded.
	beforeTOTPRecord func()
	// afterGrantTaken runs in the refresh grant after the old grant was
	// taken or read, before the new tokens are made.
	afterGrantTaken func()
	// beforeAuthzIssue runs in the authorization response before its code
	// or tokens are made.
	beforeAuthzIssue func()
	// beforeToolkitTokens runs before the Firebase toolkit mints a
	// sign-in's tokens.
	beforeToolkitTokens func()
	// hashChecked runs for every password hash checked (hashCheck).
	hashChecked func()
}

// setHooks changes the test hooks.
func (s *Server) setHooks(fn func(*testHooks)) {
	s.hookMu.Lock()
	defer s.hookMu.Unlock()
	fn(&s.hooks)
}

// hook runs the test hook pick chooses, when one is set.
func (s *Server) hook(pick func(*testHooks) func()) {
	s.hookMu.Lock()
	f := pick(&s.hooks)
	s.hookMu.Unlock()
	if f != nil {
		f()
	}
}

// Session is an authenticated browser session.
type Session struct {
	ID           string // cookie value (secret)
	Handle       string // public identifier for the admin UI
	UserID       string
	AuthTime     time.Time
	AMR          []string
	CSRF         string
	Created      time.Time
	Expires      time.Time
	LastSeen     time.Time
	IP           string
	UserAgent    string
	SAMLIndex    string
	Apps         []string // clients / SPs that received tokens or assertions
	SAMLParts    []SAMLParticipant
	PendingTOTP  string
	RegChallenge []byte
}

// New builds the server from config, creating keys and seeding the store.
func New(cfg *config.Config, log *slog.Logger) (*Server, error) {
	// The trusted client CAs are read first, so a wrong file stops the
	// start before anything is written.
	clientCAs, err := loadClientCAs(cfg.TLS.ClientCA)
	if err != nil {
		return nil, err
	}
	dataDir := cfg.DataDir
	storePath := filepath.Join(dataDir, "store.json")
	if cfg.InMemory {
		dataDir, storePath = "", ""
	}
	st, err := store.Open(storePath)
	if err != nil {
		return nil, err
	}
	u, _ := url.Parse(cfg.Issuer)
	var key *rsa.PrivateKey
	var certDER []byte
	if cfg.Signing.Key != "" {
		// A configured key is used as it is, also in memory, and nothing is
		// written to the data directory.
		key, certDER, err = loadConfiguredKey(cfg.Signing.Key, cfg.Signing.Certificate)
	} else if key, certDER, err = loadOrCreateKey(dataDir, u.Hostname()); err != nil {
		err = fmt.Errorf("signing key: %w", err)
	}
	if err != nil {
		return nil, err
	}
	current, err := newSigningKey(key, certDER)
	if err != nil {
		return nil, err
	}
	// Generated keys on disk keep their rotation state in the data
	// directory; configured and in-memory keys rotate until the next start.
	var previous []*signingKey
	var replaced []time.Time
	cut := false // more previous keys stored than signing.previous_keys keeps
	keyDir := ""
	rotated := time.Now()
	if cfg.Signing.Key == "" && dataDir != "" {
		keyDir = dataDir
		var c bool
		if previous, c, err = loadPreviousKeys(dataDir, u.Hostname(), key, cfg.PreviousKeys()); err != nil {
			return nil, err
		}
		cut = c
		if rec, ok, err := loadRotated(dataDir); err != nil {
			return nil, err
		} else if ok {
			rotated, replaced = rec.Rotated, rec.Replaced
		}
	}
	others, algConfigured, algCut, err := loadAlgKeys(cfg, dataDir)
	if err != nil {
		return nil, err
	}
	cut = cut || algCut
	prof := profileFor(cfg)
	if cfg.LegacyEntra() {
		log.Warn(`entra.tenant_id is deprecated and will be removed in the next major version; use emulate.profile "entra" with emulate.entra.tenant_id`)
	}
	s := &Server{
		cfg: cfg, store: st, keyDir: keyDir, algDir: dataDir, algConfigured: algConfigured, keyCN: u.Hostname(), log: slog.New(contextHandler{log.Handler()}),
		prof: prof, oidcIssuer: profileIssuer(prof, cfg), samlIssuer: cfg.Issuer,
		rp:       webauthn.RP{ID: cfg.WebAuthn.RPID, Name: cfg.WebAuthn.RPName, Origins: cfg.WebAuthn.Origins},
		sessions: newCache[*Session](), flows: newCache[*Flow](), pending: newCache[*Pending](),
		codes: newCache[*codeGrant](), refresh: newCache[*refreshGrant](), logouts: newCache[*logoutState](), signOuts: newCache[*signOutPick](),
		devices: newCache[*deviceGrant](), userCodes: newCache[string](), ciba: newCache[*cibaRequest](), cibaIDs: newCache[string](), assertions: newCache[struct{}](), pushed: newCache[*pushedRequest](), dpopJTIs: newCache[struct{}](), dpopNonces: newCache[struct{}](), opaque: newCache[*opaqueGrant](), toolkitMFA: newCache[*toolkitPending](), signInLinks: newCache[*signInLink](), userinfoClaims: newCache[[]string](),
		scimLog: newSCIMLog(), cycles: newCycleSchedule(), done: make(chan struct{}), stopping: make(chan struct{}),
	}
	if f := prof.samlIssuer; f != nil {
		s.samlIssuer = f(s)
	}
	s.sessions.clock, s.flows.clock, s.pending.clock, s.codes.clock, s.refresh.clock = s.now, s.now, s.now, s.now, s.now
	s.clientCAs = clientCAs
	s.refreshKey = make([]byte, 64)
	if _, err := rand.Read(s.refreshKey); err != nil {
		return nil, err
	}
	s.logouts.clock, s.signOuts.clock, s.devices.clock, s.userCodes.clock, s.ciba.clock = s.now, s.now, s.now, s.now, s.now
	s.cibaIDs.clock, s.assertions.clock, s.pushed.clock, s.dpopJTIs.clock, s.dpopNonces.clock = s.now, s.now, s.now, s.now, s.now
	s.opaque.clock, s.toolkitMFA.clock, s.signInLinks.clock, s.userinfoClaims.clock = s.now, s.now, s.now, s.now
	if prof.crossSiteSession && !cfg.Secure() {
		log.Info("the session cookie is SameSite=Lax because the issuer is http: " + crossSiteNote + ", as SameSite=None cookies must be Secure")
	}
	snap := newKeySnapshot(current, previous, others)
	snap.rotated = rotated
	snap.replaced = replaced[:min(len(replaced), snap.depth())]
	if cut {
		// A smaller signing.previous_keys: the oldest stored keys go.
		if err := s.saveKeys(snap); err != nil {
			return nil, fmt.Errorf("dropping previous signing keys beyond signing.previous_keys: %w", err)
		}
	}
	s.keySnap.Store(snap)
	s.bclTimeout.Store(int64(defaultBCLTimeout))
	s.soapTimeout.Store(int64(defaultSOAPTimeout))
	s.scimTimeout.Store(int64(defaultSCIMTimeout))
	s.bclTransport = http.DefaultTransport.(*http.Transport).Clone()
	s.guardedTransport = guardedTransport()
	if cfg.TestMode.APIKey != "" {
		s.events = newEventLog()
	}
	if err := s.loadTemplates(); err != nil {
		return nil, err
	}
	if s.dummyHash, err = s.hashPassword("not-a-real-password"); err != nil {
		return nil, err
	}
	if cfg.HashCostLowered() {
		log.Warn("password_hashing.iterations is below the default: stored password hashes are cheaper to crack; use it only for test servers", "iterations", cfg.HashIterations(), "default", config.DefaultHashIterations)
	}
	if err := s.seed(s.store); err != nil {
		return nil, fmt.Errorf("seeding from config: %w", err)
	}
	if err := s.checkStoredClientAlgs(); err != nil {
		return nil, err
	}
	persisted := false
	if cfg.Sessions.Persist {
		path := filepath.Join(cfg.DataDir, "sessions.json")
		_, err := os.Stat(path)
		persisted = err == nil
		if err := s.loadSessions(path); err != nil {
			return nil, err
		}
	}
	if err := s.loadSnapshotSessions(persisted); err != nil {
		return nil, err
	}
	s.applySeedChanges()
	if s.handler, err = s.routes(); err != nil {
		return nil, err
	}
	s.resetOutages()
	s.resetRateLimits()
	s.lockout.set(cfg.Lockout)
	s.startCycles()
	go s.cycleLoop()
	go s.janitor()
	if every, _ := cfg.KeyRotation(); every > 0 {
		go s.rotationLoop()
	}
	return s, nil
}

// Close stops the server's background work and saves the sessions file
// one last time. Call it after the HTTP server has shut down.
func (s *Server) Close() {
	s.Stopping()
	s.closeOnce.Do(func() {
		close(s.done)
		s.saveSessions()
		s.bclTransport.CloseIdleConnections()
		s.guardedTransport.CloseIdleConnections()
	})
}

// Stopping ends the requests outages hold back (delay and hang), so the
// HTTP server's graceful shutdown need not wait for them. Call it before
// shutting the HTTP server down; Close calls it too.
func (s *Server) Stopping() { s.stoppingOnce.Do(func() { close(s.stopping) }) }

// Handler returns the root HTTP handler.
func (s *Server) Handler() http.Handler { return s.handler }

// now is the server's clock: time.Now, or the one setClock gave, moved by
// the test clock.
func (s *Server) now() time.Time {
	return s.realNow().Add(time.Duration(s.clockOffset.Load()))
}

// setClock replaces the server's clock (tests).
func (s *Server) setClock(f func() time.Time) { s.clock.Store(&f) }

func (s *Server) janitor() {
	t := time.NewTicker(time.Minute)
	defer t.Stop()
	for {
		select {
		case <-t.C:
			s.sweep()
		case <-s.done:
			return
		}
	}
}

// sweep drops expired entries from every in-memory cache
// (TestSweepEveryCache checks that none is left out).
func (s *Server) sweep() {
	s.sessions.sweep()
	s.flows.sweep()
	s.pending.sweep()
	s.codes.sweep()
	s.refresh.sweep()
	s.logouts.sweep()
	s.signOuts.sweep()
	s.devices.sweep()
	s.userCodes.sweep()
	s.ciba.sweep()
	s.cibaIDs.sweep()
	s.assertions.sweep()
	s.pushed.sweep()
	s.dpopJTIs.sweep()
	s.dpopNonces.sweep()
	s.opaque.sweep()
	s.toolkitMFA.sweep()
	s.signInLinks.sweep()
	s.userinfoClaims.sweep()
}

func (s *Server) routes() (http.Handler, error) {
	mux := s.rootMux()
	s.surface = s.surfacePaths()
	// The profile's endpoints, next to the root ones.
	for _, rt := range s.profileRoutes() {
		if err := s.handleProfileRoute(mux, s.prof.name, rt); err != nil {
			return nil, err
		}
	}
	return s.middleware(mux), nil
}

// handleProfileRoute registers a profile route, with CORS when it has an
// alias, turning ServeMux's panic for a pattern that clashes with a root
// route into an error naming the profile.
func (s *Server) handleProfileRoute(mux *http.ServeMux, profile string, rt route) (err error) {
	defer func() {
		if r := recover(); r != nil {
			err = fmt.Errorf("emulation profile %s: route %q: %v", profile, rt.pattern, r)
		}
	}()
	if rt.alias != "" {
		// The table's methods and OPTIONS replace the pattern's method.
		path := rt.pattern
		if _, p, ok := strings.Cut(rt.pattern, " "); ok {
			path = p
		}
		if err := s.handleCORS(mux, rt.alias, path, rt.h); err != nil {
			return fmt.Errorf("emulation profile %s: route %q: %w", profile, rt.pattern, err)
		}
		return nil
	}
	mux.HandleFunc(rt.pattern, rt.h)
	return nil
}

// rootMux registers IdPify's own routes, which every profile keeps.
func (s *Server) rootMux() *http.ServeMux {
	mux := http.NewServeMux()
	static, _ := fs.Sub(webFS, "web/static")
	mux.Handle("GET /static/", http.StripPrefix("/static/", http.FileServer(http.FS(static))))
	mux.HandleFunc("GET /static/ds/{file}", s.handleDesignCSS)
	mux.HandleFunc("GET /favicon.ico", handleFavicon)
	mux.HandleFunc("GET /{$}", func(w http.ResponseWriter, r *http.Request) { http.Redirect(w, r, "/account", http.StatusFound) })
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, r *http.Request) { w.Write([]byte("ok")) })

	// Login pipeline
	mux.HandleFunc("GET /login", s.handleLoginPage)
	mux.HandleFunc("POST /login", s.handleLoginPassword)
	mux.HandleFunc("GET /login/mfa", s.handleMFAPage)
	mux.HandleFunc("POST /login/totp", s.handleLoginTOTP)
	mux.HandleFunc("POST /login/passkey/begin", s.handleLoginPasskeyBegin)
	mux.HandleFunc("POST /login/passkey/finish", s.handleLoginPasskeyFinish)
	mux.HandleFunc("GET /login/enroll", s.handleEnrollPage)
	mux.HandleFunc("POST /login/enroll/totp", s.handleEnrollTOTP)
	mux.HandleFunc("POST /login/enroll/passkey/begin", s.handleEnrollPasskeyBegin)
	mux.HandleFunc("POST /login/enroll/passkey/finish", s.handleEnrollPasskeyFinish)
	mux.HandleFunc("POST /login/cancel", s.handleLoginCancel)
	mux.HandleFunc("GET /logout", s.handleLogout)
	mux.HandleFunc("POST /logout", s.handleLogout)
	mux.HandleFunc("GET /logout/continue", s.handleLogoutContinue)

	// OIDC / OAuth 2.0
	mux.HandleFunc("/authorize", s.handleAuthorize)
	mux.HandleFunc("GET /authorize/resume", s.handleAuthorizeResume)
	mux.HandleFunc("GET /consent", s.handleConsentPage)
	mux.HandleFunc("POST /consent", s.handleConsentAnswer)
	// The endpoints a browser app calls with fetch(), with CORS (cors.go).
	for path, h := range map[string]http.HandlerFunc{
		"/.well-known/openid-configuration":       s.handleDiscovery,
		"/.well-known/oauth-authorization-server": s.handleDiscovery,
		"/jwks":       s.handleJWKS,
		"/token":      s.handleToken,
		"/userinfo":   s.handleUserinfo,
		"/introspect": s.handleIntrospect,
		"/revoke":     s.handleRevoke,
		"/par":        s.handlePAR,
	} {
		s.mustHandleCORS(mux, path, path, h)
	}
	s.testAPIRoutes(mux)
	s.registrationRoutes(mux)
	s.deviceRoutes(mux)
	s.cibaRoutes(mux)
	// SAML 2.0
	mux.HandleFunc("GET /saml/metadata", s.outageWrap("saml_metadata", s.handleSAMLMetadata))
	mux.HandleFunc("/saml/sso", s.handleSAMLSSO)
	mux.HandleFunc("GET /saml/resume", s.handleSAMLResume)
	mux.HandleFunc("GET /saml/idp-init", s.handleSAMLIdPInit)
	mux.HandleFunc("/saml/slo", s.handleSAMLSLO)
	mux.HandleFunc("POST /saml/slo/soap", s.handleSAMLSLOSOAP)

	// Account self-service
	mux.HandleFunc("GET /account", s.requireUser(s.handleAccount))
	mux.HandleFunc("POST /account/password", s.requireUser(s.handleAccountPassword))
	mux.HandleFunc("GET /account/totp", s.requireUser(s.handleAccountTOTPPage))
	mux.HandleFunc("POST /account/totp", s.requireUser(s.handleAccountTOTPConfirm))
	mux.HandleFunc("POST /account/totp/disable", s.requireUser(s.handleAccountTOTPDisable))
	mux.HandleFunc("POST /account/passkeys/begin", s.requireUser(s.handleAccountPasskeyBegin))
	mux.HandleFunc("POST /account/passkeys/finish", s.requireUser(s.handleAccountPasskeyFinish))
	mux.HandleFunc("POST /account/passkeys/{id}/delete", s.requireUser(s.handleAccountPasskeyDelete))
	mux.HandleFunc("POST /account/consents/delete", s.requireUser(s.handleAccountConsentDelete))
	mux.HandleFunc("POST /account/sign-out-everywhere", s.requireUser(s.handleAccountSignOutEverywhere))

	// Admin UI
	a := s.requireAdmin
	mux.HandleFunc("GET /admin", a(s.handleAdminDashboard))
	mux.HandleFunc("GET /admin/users", a(s.handleAdminUsers))
	mux.HandleFunc("GET /admin/users/new", a(s.handleAdminUserForm))
	mux.HandleFunc("GET /admin/users/import", a(s.handleAdminUsersImportForm))
	mux.HandleFunc("POST /admin/users/import", a(s.handleAdminUsersImport))
	mux.HandleFunc("GET /admin/users/generate", a(s.handleAdminUsersGenerateForm))
	mux.HandleFunc("POST /admin/users/generate", a(s.handleAdminUsersGenerate))
	mux.HandleFunc("POST /admin/users/new", a(s.handleAdminUserSave))
	mux.HandleFunc("GET /admin/users/{id}", a(s.handleAdminUserForm))
	mux.HandleFunc("POST /admin/users/{id}", a(s.handleAdminUserSave))
	mux.HandleFunc("POST /admin/users/{id}/delete", a(s.handleAdminUserDelete))
	mux.HandleFunc("POST /admin/users/{id}/reset-mfa", a(s.handleAdminUserResetMFA))
	mux.HandleFunc("POST /admin/users/{id}/revoke-sessions", a(s.handleAdminUserRevokeSessions))
	mux.HandleFunc("POST /admin/users/{id}/unlock", a(s.handleAdminUserUnlock))
	mux.HandleFunc("POST /authorize/account", s.handlePickAccount)
	mux.HandleFunc("POST /logout/account", s.handleSignOutPick)
	mux.HandleFunc("POST /admin/users/{id}/passkeys/{pk}/delete", a(s.handleAdminUserPasskeyDelete))
	mux.HandleFunc("GET /admin/clients", a(s.handleAdminClients))
	mux.HandleFunc("GET /admin/clients/new", a(s.handleAdminClientForm))
	mux.HandleFunc("POST /admin/clients/new", a(s.handleAdminClientSave))
	mux.HandleFunc("GET /admin/clients/{id}", a(s.handleAdminClientForm))
	mux.HandleFunc("POST /admin/clients/{id}", a(s.handleAdminClientSave))
	mux.HandleFunc("POST /admin/clients/{id}/delete", a(s.handleAdminClientDelete))
	mux.HandleFunc("POST /admin/clients/{id}/rotate", a(s.handleAdminClientRotate))
	mux.HandleFunc("GET /admin/sps", a(s.handleAdminSPs))
	mux.HandleFunc("GET /admin/sps/new", a(s.handleAdminSPForm))
	mux.HandleFunc("POST /admin/sps/new", a(s.handleAdminSPSave))
	mux.HandleFunc("GET /admin/sps/{key}", a(s.handleAdminSPForm))
	mux.HandleFunc("POST /admin/sps/{key}", a(s.handleAdminSPSave))
	mux.HandleFunc("POST /admin/sps/{key}/delete", a(s.handleAdminSPDelete))
	mux.HandleFunc("GET /admin/snapshots", a(s.handleAdminSnapshots))
	mux.HandleFunc("GET /admin/snapshots/new", a(s.handleAdminSnapshotForm))
	mux.HandleFunc("POST /admin/snapshots/new", a(s.handleAdminSnapshotSave))
	mux.HandleFunc("GET /admin/snapshots/upload", a(s.handleAdminSnapshotUploadForm))
	mux.HandleFunc("POST /admin/snapshots/upload", a(s.handleAdminSnapshotUpload))
	mux.HandleFunc("GET /admin/snapshots/{name}/download", a(s.handleAdminSnapshotDownload))
	mux.HandleFunc("POST /admin/snapshots/{name}/restore", a(s.handleAdminSnapshotRestore))
	mux.HandleFunc("POST /admin/snapshots/{name}/delete", a(s.handleAdminSnapshotDelete))
	mux.HandleFunc("GET /admin/outages", a(s.handleAdminOutages))
	mux.HandleFunc("GET /admin/outages/new", a(s.handleAdminOutageForm))
	mux.HandleFunc("POST /admin/outages/new", a(s.handleAdminOutageAdd))
	mux.HandleFunc("POST /admin/outages/{id}/end", a(s.handleAdminOutageEnd))
	mux.HandleFunc("POST /admin/outages/end-all", a(s.handleAdminOutagesEndAll))
	mux.HandleFunc("GET /admin/rate-limits", a(s.handleAdminRateLimits))
	mux.HandleFunc("GET /admin/rate-limits/new", a(s.handleAdminRateLimitForm))
	mux.HandleFunc("POST /admin/rate-limits/new", a(s.handleAdminRateLimitAdd))
	mux.HandleFunc("POST /admin/rate-limits/{id}/remove", a(s.handleAdminRateLimitRemove))
	mux.HandleFunc("POST /admin/rate-limits/remove-all", a(s.handleAdminRateLimitsRemoveAll))
	mux.HandleFunc("GET /admin/export", a(s.handleAdminExport))
	mux.HandleFunc("GET /admin/export/config.json", a(s.handleAdminExportFile))
	mux.HandleFunc("GET /admin/provisioning", a(s.handleAdminTargets))
	mux.HandleFunc("GET /admin/provisioning/new", a(s.handleAdminTargetForm))
	mux.HandleFunc("POST /admin/provisioning/new", a(s.handleAdminTargetSave))
	mux.HandleFunc("GET /admin/provisioning/{id}", a(s.handleAdminTargetForm))
	mux.HandleFunc("POST /admin/provisioning/{id}", a(s.handleAdminTargetSave))
	mux.HandleFunc("POST /admin/provisioning/{id}/delete", a(s.handleAdminTargetDelete))
	mux.HandleFunc("POST /admin/provisioning/{id}/sync", a(s.handleAdminTargetRun("synced")))
	mux.HandleFunc("POST /admin/provisioning/{id}/restart", a(s.handleAdminTargetRun("restarted")))
	mux.HandleFunc("POST /admin/provisioning/{id}/provision", a(s.handleAdminTargetRun("provisioned")))
	mux.HandleFunc("POST /admin/provisioning/{id}/deprovision", a(s.handleAdminTargetRun("deprovisioned")))
	mux.HandleFunc("GET /admin/sessions", a(s.handleAdminSessions))
	mux.HandleFunc("POST /admin/sessions/{handle}/revoke", a(s.handleAdminSessionRevoke))
	mux.HandleFunc("POST /admin/keys/rotate", a(s.handleAdminKeys(s.rotateKeys, "key-rotated")))
	mux.HandleFunc("POST /admin/keys/retire", a(s.handleAdminKeys(s.retireKey, "key-retired")))
	return mux
}

// handleFavicon answers the request browsers make for /favicon.ico on their
// own (pages link /static/favicon.svg) with the same icon.
func handleFavicon(w http.ResponseWriter, r *http.Request) {
	b, err := webFS.ReadFile("web/static/favicon.svg")
	if err != nil {
		http.NotFound(w, r)
		return
	}
	w.Header().Set("Content-Type", "image/svg+xml")
	w.Header().Set("Cache-Control", "public, max-age=86400")
	w.Write(b)
}

// ---- middleware ----

type statusWriter struct {
	http.ResponseWriter
	status int
	log    *reqLog
}

func (w *statusWriter) Unwrap() http.ResponseWriter { return w.ResponseWriter }

func (w *statusWriter) WriteHeader(code int) { w.status = code; w.ResponseWriter.WriteHeader(code) }

// basePolicy is every response's content security policy. A page with
// front-channel logout frames gets it with their origins in frame-src
// (cspWithFrames), and nothing else changed; the web-message page gets
// its target origin in frame-ancestors (cspFramableBy).
const basePolicy = "default-src 'self'; img-src 'self' data:; style-src 'self'; script-src 'self'; frame-ancestors 'none'; base-uri 'none'"

// cspFramableBy is basePolicy with frame-ancestors naming origin instead
// of 'none', for the web-message page. origin comes from
// config.RedirectOrigin, so it is one source expression.
func cspFramableBy(origin string) string {
	return strings.Replace(basePolicy, "frame-ancestors 'none'", "frame-ancestors "+origin, 1)
}

func (s *Server) middleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		start := time.Now()
		h := w.Header()
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("Referrer-Policy", "no-referrer")
		h.Set("Content-Security-Policy", basePolicy)
		h.Set("X-Frame-Options", "DENY")
		limit := int64(1 << 20)
		if largeUpload(r) {
			limit = maxSnapshotSize + 1<<20
		}
		r.Body = http.MaxBytesReader(w, r.Body, limit)
		rl := &reqLog{ID: newRequestID(r), Trace: parseTraceContext(r.Header)}
		h.Set(requestIDHeader, rl.ID)
		r = r.WithContext(context.WithValue(r.Context(), reqLogKey{}, rl))
		sw := &statusWriter{ResponseWriter: w, status: 200, log: rl}
		defer func() {
			if rec := recover(); rec != nil {
				if rec == http.ErrAbortHandler {
					// A deliberate abort (an outage's drop): net/http
					// closes the connection without an answer.
					panic(rec)
				}
				s.log.ErrorContext(r.Context(), "panic", "err", rec, "path", r.URL.Path)
				http.Error(sw, "internal error", http.StatusInternalServerError)
			}
			if !strings.HasPrefix(r.URL.Path, "/static/") {
				s.logRequest(r, sw, time.Since(start).Round(time.Millisecond))
			}
		}()
		next.ServeHTTP(sw, r)
	})
}

// ---- sessions & cookies ----

func (s *Server) setCookie(w http.ResponseWriter, name, value string, maxAge time.Duration) {
	c := &http.Cookie{Name: name, Value: value, Path: "/", HttpOnly: true, Secure: s.cfg.Secure(), SameSite: http.SameSiteLaxMode}
	if name == sessionCookie || name == accountsCookie || name == signedOutCookie {
		c.SameSite = s.sessionSameSite()
	}
	if maxAge < 0 {
		c.MaxAge = -1
	} else if maxAge > 0 {
		c.MaxAge = int(maxAge.Seconds())
	}
	http.SetCookie(w, c)
}

// sessionSameSite is the session cookie's SameSite attribute: None under
// a profile with crossSiteSession (Auth0) and an https issuer, so a hidden
// frame on another site gets the session, else Lax. The flow cookie is
// always Lax: only IdPify's own pages use it, in a top-level window.
func (s *Server) sessionSameSite() http.SameSite {
	if s.prof.crossSiteSession && s.cfg.Secure() {
		return http.SameSiteNoneMode
	}
	return http.SameSiteLaxMode
}

// currentSession returns the valid session for the request, or nil.
func (s *Server) currentSession(r *http.Request) (*Session, *store.User) {
	c, err := r.Cookie(sessionCookie)
	if err != nil || c.Value == "" {
		return nil, nil
	}
	sess, ok := s.sessions.get(c.Value)
	if !ok {
		return nil, nil
	}
	u, err := s.store.User(sess.UserID)
	if err != nil || u.Disabled {
		s.sessions.del(sess.ID)
		return nil, nil
	}
	s.sessions.touch(sess.ID, func(x *Session) { x.LastSeen = s.now() })
	return sess, u
}

func (s *Server) createSession(w http.ResponseWriter, r *http.Request, userID string, authTime time.Time, amr []string) *Session {
	var old *Session
	if c, err := r.Cookie(sessionCookie); err == nil {
		old, _ = s.sessions.get(c.Value)
	}
	s.unmarkSignedOut(w, r, userID)
	switch {
	case s.prof.accountPicker != "" && (old == nil || old.UserID != userID):
		// Another user (or none): the earlier account stays signed in, and
		// an earlier session of this user among the browser's accounts is
		// continued.
		old = s.keepAccounts(w, r, old, userID)
	case s.prof.accountPicker != "":
		s.sessions.del(old.ID)
		s.keepAccounts(w, r, nil, userID) // drops stale copies of this user
	case old != nil:
		s.sessions.del(old.ID)
	}
	now := s.now()
	sess := &Session{
		ID: store.RandomToken(32), Handle: store.RandomToken(9), UserID: userID, AuthTime: authTime,
		AMR: dedupe(amr), CSRF: store.RandomToken(24), Created: now, LastSeen: now,
		Expires: now.Add(s.cfg.Tokens.SessionTTL.Duration), IP: s.clientIP(r), UserAgent: r.UserAgent(),
		SAMLIndex: "_" + store.NewID(),
	}
	// The same user signing in again (a step-up, prompt=login) keeps the
	// session's identity and the apps it signed in to, as real IdPs do, so
	// logout still reaches them; the cookie value and CSRF token are new.
	if old != nil && old.UserID == userID {
		sess.Handle, sess.SAMLIndex, sess.Created = old.Handle, old.SAMLIndex, old.Created
		sess.Apps, sess.SAMLParts = slices.Clone(old.Apps), slices.Clone(old.SAMLParts)
	}
	s.sessions.put(sess.ID, sess, s.cfg.Tokens.SessionTTL.Duration)
	s.setCookie(w, sessionCookie, sess.ID, 0)
	return sess
}

func (s *Server) addApp(sess *Session, app string) {
	s.sessions.update(sess.ID, func(x *Session) {
		if !slices.Contains(x.Apps, app) {
			x.Apps = append(x.Apps, app)
		}
	})
}

// clientIP is the address a request came from, for display in the session
// lists. X-Forwarded-For counts only behind a trusted proxy, and then its
// last entry: proxies append the address they saw, so the last one was
// written by the nearest proxy and the earlier ones by whoever sent the
// request.
func (s *Server) clientIP(r *http.Request) string {
	if s.cfg.TrustProxy {
		entries := strings.Split(strings.Join(r.Header.Values("X-Forwarded-For"), ","), ",")
		if last := strings.TrimSpace(entries[len(entries)-1]); last != "" {
			return last
		}
	}
	host := r.RemoteAddr
	if i := strings.LastIndexByte(host, ':'); i > 0 {
		host = host[:i]
	}
	return strings.Trim(host, "[]")
}

func (s *Server) requireUser(h func(http.ResponseWriter, *http.Request, *Session, *store.User)) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		sess, u := s.currentSession(r)
		if sess == nil {
			if r.Method == http.MethodGet {
				s.startFlow(w, r, nil, r.URL.RequestURI(), nil)
				return
			}
			http.Error(w, "not signed in", http.StatusUnauthorized)
			return
		}
		if r.Method == http.MethodPost && !s.checkCSRF(r, sess) {
			http.Error(w, "invalid CSRF token", http.StatusForbidden)
			return
		}
		h(w, r, sess, u)
	}
}

func (s *Server) requireAdmin(h func(http.ResponseWriter, *http.Request, *Session, *store.User)) http.HandlerFunc {
	return s.requireUser(func(w http.ResponseWriter, r *http.Request, sess *Session, u *store.User) {
		if !u.Admin {
			s.renderError(w, r, http.StatusForbidden, "Admins only", "Your account does not have administrator access.")
			return
		}
		h(w, r, sess, u)
	})
}

func (s *Server) checkCSRF(r *http.Request, sess *Session) bool {
	tok := r.Header.Get("X-CSRF-Token")
	if tok == "" {
		tok = r.PostFormValue("csrf")
	}
	return tok != "" && subtle.ConstantTimeCompare([]byte(tok), []byte(sess.CSRF)) == 1
}

// ---- rendering ----

type page struct {
	Title   string
	Section string
	User    *store.User
	Session *Session
	CSRF    string
	Flash   string
	Warning string
	Error   string
	Issuer  string
	D       any
	// Frames are front-channel logout frames to show on the page; a page
	// with frames gets their origins in its frame-src.
	Frames []logoutFrame
	// FrameAncestor is the one origin that may frame the page: only the
	// web-message page sets it (its target origin, from
	// config.RedirectOrigin). Every other page may not be framed.
	FrameAncestor string
	// CIBA shows the account's Sign-in requests (ciba.enabled).
	CIBA bool
	// ProvFailed are the provisioning targets a user change failed at,
	// shown with links to their logs.
	ProvFailed []option
	// ProvLabel introduces them: "Failed at" or "Held back at".
	ProvLabel string
	// RequestID is the answer's X-Request-Id, shown on the error page.
	RequestID string
}

var funcs = template.FuncMap{
	"icon":       icon,
	"dict":       dict,
	"initial":    initial,
	"join":       strings.Join,
	"lines":      func(v []string) string { return strings.Join(v, "\n") },
	"outageRole": func(r string) string { return outageRoleLabels[r] },
	"outageMode": func(m string) string { return outageModeLabels[m] },
	"duration":   shortDuration,
	"fmtTime": func(t time.Time) string {
		if t.IsZero() {
			return "—"
		}
		return t.Local().Format("2006-01-02 15:04")
	},
	"ago": func(t time.Time) string {
		if t.IsZero() {
			return "never"
		}
		d := time.Since(t).Round(time.Second)
		switch {
		case d < time.Minute:
			return "just now"
		case d < time.Hour:
			return fmt.Sprintf("%dm ago", int(d.Minutes()))
		case d < 48*time.Hour:
			return fmt.Sprintf("%dh ago", int(d.Hours()))
		}
		return fmt.Sprintf("%dd ago", int(d.Hours()/24))
	},
	"spkey": store.SPKey,
	"json": func(v any) string {
		if v == nil {
			return ""
		}
		b, _ := json.MarshalIndent(v, "", "  ")
		return string(b)
	},
	"contains": func(list []string, v string) bool { return slices.Contains(list, v) },
	// qr renders text as an inline SVG QR code (generated server-side, so it
	// works under the strict CSP).
	"qr": func(text any) template.HTML { return template.HTML(qr.SVG(fmt.Sprint(text))) },
}

func (s *Server) loadTemplates() error {
	t, err := pageTemplates()
	s.tmpl = t
	return err
}

// pageTemplates parses the embedded pages once per process: they and
// funcs never change, and a parsed html/template is safe to execute from
// many goroutines, so every Server shares one read-only map. (Parsing
// them per server made the test suite's memory grow with its servers.)
var pageTemplates = sync.OnceValues(func() (map[string]*template.Template, error) {
	out := map[string]*template.Template{}
	pages, err := fs.Glob(webFS, "web/templates/*.html")
	if err != nil {
		return nil, err
	}
	for _, p := range pages {
		name := strings.TrimSuffix(filepath.Base(p), ".html")
		if name == "layout" {
			continue
		}
		t, err := template.New(name).Funcs(funcs).ParseFS(webFS, "web/templates/layout.html", p)
		if err != nil {
			return nil, fmt.Errorf("template %s: %w", name, err)
		}
		out[name] = t
	}
	return out, nil
})

func (s *Server) render(w http.ResponseWriter, status int, name string, p page) {
	t, ok := s.tmpl[name]
	if !ok {
		http.Error(w, "missing template "+name, http.StatusInternalServerError)
		return
	}
	p.Issuer, p.CIBA = s.cfg.Issuer, s.cfg.CIBA.Enabled
	p.RequestID = w.Header().Get(requestIDHeader)
	if p.Error != "" {
		noteRefusal(w, "", p.Error)
	}
	if p.Session != nil {
		p.CSRF = p.Session.CSRF
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	if len(p.Frames) > 0 {
		w.Header().Set("Content-Security-Policy", cspWithFrames(p.Frames))
	}
	if p.FrameAncestor != "" {
		// X-Frame-Options has no way to name an origin, and DENY would
		// win over frame-ancestors in older browsers.
		w.Header().Set("Content-Security-Policy", cspFramableBy(p.FrameAncestor))
		w.Header().Del("X-Frame-Options")
	}
	w.WriteHeader(status)
	if err := t.ExecuteTemplate(w, "layout", p); err != nil {
		s.log.Error("render", "template", name, "err", err)
	}
}

func (s *Server) renderError(w http.ResponseWriter, r *http.Request, status int, title, msg string) {
	sess, u := s.currentSession(r)
	s.render(w, status, "error", page{Title: title, Error: msg, Session: sess, User: u})
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	if status >= 400 {
		noteJSONRefusal(w, v)
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

// ---- helpers ----

func dedupe(v []string) []string {
	out := []string{}
	for _, s := range v {
		if s != "" && !slices.Contains(out, s) {
			out = append(out, s)
		}
	}
	return out
}

func hasMFA(amr []string) bool { return slices.Contains(amr, "mfa") }

func acrFor(amr []string) string {
	if hasMFA(amr) {
		return "mfa"
	}
	return "1fa"
}

// splitList splits on newlines and commas, trimming blanks.
func splitList(s string) []string {
	out := []string{}
	for _, f := range strings.FieldsFunc(s, func(r rune) bool { return r == '\n' || r == ',' || r == '\r' }) {
		if f = strings.TrimSpace(f); f != "" {
			out = append(out, f)
		}
	}
	return out
}

// safeReturn only allows local absolute paths as post-login targets. A
// control character is refused too: browsers drop tabs and line breaks
// from URLs, which would turn "/<TAB>/host" into "//host", another site.
func safeReturn(p string) string {
	if p == "" || !strings.HasPrefix(p, "/") || strings.HasPrefix(p, "//") || strings.Contains(p, "\\") ||
		strings.ContainsFunc(p, func(c rune) bool { return c < 0x20 || c == 0x7f }) {
		return "/account"
	}
	return p
}

// ---- TTL cache ----

type cacheItem[T any] struct {
	v   T
	exp time.Time
}

type cache[T any] struct {
	mu sync.Mutex
	m  map[string]cacheItem[T]
	// onChange, when set, is called after every change except touch and
	// sweep, outside the lock. Persisted caches save through it.
	onChange func()
	// clock decides expiry: the server's clock (with the test clock's
	// move), set by New; nil is time.Now.
	clock func() time.Time
}

// now is the cache's clock.
func (c *cache[T]) now() time.Time {
	if c.clock != nil {
		return c.clock()
	}
	return time.Now()
}

func newCache[T any]() *cache[T] { return &cache[T]{m: map[string]cacheItem[T]{}} }

func (c *cache[T]) changed() {
	if c.onChange != nil {
		c.onChange()
	}
}

func (c *cache[T]) put(k string, v T, ttl time.Duration) {
	c.mu.Lock()
	c.m[k] = cacheItem[T]{v, c.now().Add(ttl)}
	c.mu.Unlock()
	c.changed()
}

// putNew adds an entry only when the key has no live entry, and reports
// whether it did.
func (c *cache[T]) putNew(k string, v T, ttl time.Duration) bool {
	c.mu.Lock()
	if it, ok := c.m[k]; ok && !c.now().After(it.exp) {
		c.mu.Unlock()
		return false
	}
	c.m[k] = cacheItem[T]{v, c.now().Add(ttl)}
	c.mu.Unlock()
	c.changed()
	return true
}

func (c *cache[T]) get(k string) (T, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	it, ok := c.m[k]
	if !ok || c.now().After(it.exp) {
		var zero T
		return zero, false
	}
	return it.v, true
}

// take returns and removes an entry (single use).
func (c *cache[T]) take(k string) (T, bool) {
	c.mu.Lock()
	it, ok := c.m[k]
	delete(c.m, k)
	c.mu.Unlock()
	if ok {
		c.changed()
	}
	if !ok || c.now().After(it.exp) {
		var zero T
		return zero, false
	}
	return it.v, true
}

// takeIf returns and removes a live entry when ok holds for it, under one
// lock, so two callers cannot both take it. An entry for which ok fails
// stays.
func (c *cache[T]) takeIf(k string, ok func(T) bool) (T, bool) {
	c.mu.Lock()
	it, found := c.m[k]
	if !found || c.now().After(it.exp) || !ok(it.v) {
		c.mu.Unlock()
		var zero T
		return zero, false
	}
	delete(c.m, k)
	c.mu.Unlock()
	c.changed()
	return it.v, true
}

func (c *cache[T]) update(k string, fn func(T)) bool {
	if !c.modify(k, fn) {
		return false
	}
	c.changed()
	return true
}

// touch is update for changes not worth saving at once (such as the time a
// session was last seen): they are saved with the next change or at Close.
func (c *cache[T]) touch(k string, fn func(T)) bool { return c.modify(k, fn) }

func (c *cache[T]) modify(k string, fn func(T)) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	it, ok := c.m[k]
	if !ok || c.now().After(it.exp) {
		return false
	}
	fn(it.v)
	return true
}

func (c *cache[T]) del(k string) {
	c.mu.Lock()
	_, ok := c.m[k]
	delete(c.m, k)
	c.mu.Unlock()
	if ok {
		c.changed()
	}
}

// clear removes every entry.
func (c *cache[T]) clear() {
	c.mu.Lock()
	clear(c.m)
	c.mu.Unlock()
	c.changed()
}

func (c *cache[T]) sweep() {
	c.mu.Lock()
	now := c.now()
	for k, it := range c.m {
		if now.After(it.exp) {
			delete(c.m, k)
		}
	}
	c.mu.Unlock()
}

func (c *cache[T]) each(fn func(k string, v T)) {
	c.mu.Lock()
	defer c.mu.Unlock()
	now := c.now()
	for k, it := range c.m {
		if !now.After(it.exp) {
			fn(k, it.v)
		}
	}
}

// persistedItem is a cache entry as the sessions file holds it.
type persistedItem[T any] struct {
	Value   T         `json:"value"`
	Expires time.Time `json:"expires"`
}

// marshal encodes the live entries. It holds the lock while encoding, so
// values changed only through update and touch are read consistently.
func (c *cache[T]) marshal() ([]byte, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	now := c.now()
	out := make(map[string]persistedItem[T], len(c.m))
	for k, it := range c.m {
		if !now.After(it.exp) {
			out[k] = persistedItem[T]{it.v, it.exp}
		}
	}
	return json.Marshal(out)
}

// load adds the live entries of what marshal wrote.
func (c *cache[T]) load(raw []byte) error {
	var in map[string]persistedItem[T]
	if err := json.Unmarshal(raw, &in); err != nil {
		return err
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	now := c.now()
	for k, it := range in {
		if !now.After(it.Expires) {
			c.m[k] = cacheItem[T]{it.Value, it.Expires}
		}
	}
	return nil
}

// otpURL returns an otpauth:// URI that html/template will leave intact in
// href attributes (it would otherwise replace the unknown scheme).
func otpURL(issuer, account, secret string) template.URL {
	return template.URL(totp.URI(issuer, account, secret))
}
