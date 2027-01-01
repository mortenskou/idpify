package server

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"slices"
	"strings"

	"github.com/mortenskou/idpify/internal/config"
	"github.com/mortenskou/idpify/internal/store"
)

// exportVar is a variable an export without credentials refers to: its
// name and what it stands for.
type exportVar struct {
	Name, For string
}

// exportSecretPaths are the settings (by JSON path) the export writes as
// variables without credentials. TestExportSecretFieldsKnown makes a new
// secret-looking setting name one of these or be left off on purpose.
var exportSecretPaths = map[string]bool{
	"admin.password": true, "admin.password_hash": true,
	"test_mode.api_key":                 true,
	"registration.initial_access_token": true,
	"emulate.firebase.api_key":          true,
	"users.password":                    true,
	"users.password_hash":               true,
	"users.ciba_user_code_hash":         true,
	"users.totp_secret":                 true, // left out without credentials
	"clients.client_secret":             true,
	"provisioning.token":                true,
}

// exportBuilder collects the references of one export.
type exportBuilder struct {
	nonce string
	refs  map[string]string // placeholder to variable name
	vars  []exportVar
	names map[string]bool
}

// ref returns a placeholder that Marshal writes as ${NAME}, NAME made from
// parts (upper case, other characters as _, a clash numbered).
func (x *exportBuilder) ref(what string, parts ...string) string {
	var b strings.Builder
	b.WriteString("IDP")
	for _, p := range parts {
		b.WriteByte('_')
		for _, r := range strings.ToUpper(p) {
			if r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' {
				b.WriteRune(r)
			} else {
				b.WriteByte('_')
			}
		}
	}
	name := b.String()
	for i := 2; x.names[name]; i++ {
		name = fmt.Sprintf("%s_%d", b.String(), i)
	}
	x.names[name] = true
	x.vars = append(x.vars, exportVar{Name: name, For: what})
	ph := fmt.Sprintf("\x00%s:%d", x.nonce, len(x.vars))
	x.refs[ph] = name
	return ph
}

// exportConfig writes the running server as a configuration document: the
// settings as loaded, the admin block, and the users, clients, service
// providers and provisioning targets as stored. Without credentials every
// secret is a ${NAME} reference (listed in the variables) and passkeys and
// TOTP seeds are left out; with credentials the stored hashes, seeds,
// passkeys and secrets are written, so a server started from the document
// holds the same records.
// exportOptions say what an export holds: credentials instead of
// variables, and for a snapshot (state) the users' consents and creation
// times, the outages, rate limits and lockout in force, the snapshot block
// and, with sessions, the sessions and tokens.
type exportOptions struct {
	credentials, state, sessions bool
	name                         string
}

func (s *Server) exportConfig(o exportOptions) ([]byte, []exportVar, error) {
	credentials := o.credentials
	nonce := make([]byte, 16)
	rand.Read(nonce)
	x := &exportBuilder{nonce: hex.EncodeToString(nonce), refs: map[string]string{}, names: map[string]bool{}}
	// A deep copy of the settings: the export changes its seeds.
	raw, err := json.Marshal(s.cfg)
	if err != nil {
		return nil, nil, err
	}
	var c config.Config
	if err := json.Unmarshal(raw, &c); err != nil {
		return nil, nil, err
	}
	if !credentials {
		if c.TestMode.APIKey != "" {
			c.TestMode.APIKey = x.ref("The test API key", "TEST", "API", "KEY")
		}
		if c.Registration.InitialAccessToken != "" {
			c.Registration.InitialAccessToken = x.ref("The initial access token for registration", "REGISTRATION", "TOKEN")
		}
		if c.Emulate.Firebase.APIKey != "" {
			c.Emulate.Firebase.APIKey = x.ref("The Firebase toolkit's API key", "FIREBASE", "API", "KEY")
		}
	}
	c.Users, c.Clients, c.ServiceProviders, c.Provisioning = nil, nil, nil, nil
	for _, u := range s.store.Users() {
		if u.Managed {
			c.Admin.ID = u.ID
			c.Admin.Password, c.Admin.PasswordHash = "", ""
			if credentials {
				c.Admin.PasswordHash = u.PasswordHash
			} else {
				c.Admin.Password = x.ref("The admin's password", "ADMIN", "PASSWORD")
			}
			continue
		}
		us := userSeed(u, credentials, x)
		if o.state {
			us.CreatedAt = u.CreatedAt
			for id, cn := range u.Consents {
				if us.Consents == nil {
					us.Consents = map[string][]string{}
				}
				us.Consents[id] = slices.Clone(cn.Scopes)
			}
		}
		c.Users = append(c.Users, us)
	}
	for _, cl := range s.store.Clients() {
		c.Clients = append(c.Clients, clientSeed(cl, credentials, x))
	}
	for _, sp := range s.store.SPs() {
		c.ServiceProviders = append(c.ServiceProviders, spSeed(sp))
	}
	for _, t := range s.store.Targets() {
		c.Provisioning = append(c.Provisioning, targetSeed(t, credentials, x))
	}
	if o.state {
		if err := s.exportState(&c, o); err != nil {
			return nil, nil, err
		}
	}
	doc, err := config.Marshal(&c, x.refs)
	if err != nil {
		return nil, nil, err
	}
	return doc, x.vars, nil
}

// userSeed is the seed that gives u (the inverse of applyUserSeed).
func userSeed(u *store.User, credentials bool, x *exportBuilder) config.UserSeed {
	us := config.UserSeed{ID: u.ID, Disabled: u.Disabled, Username: u.Username, Email: u.Email, Name: u.Name,
		Groups: slices.Clone(u.Groups), Claims: u.Claims, Admin: u.Admin, MFA: u.MFA}
	if credentials {
		us.PasswordHash, us.CIBAUserCodeHash = u.PasswordHash, u.CIBAUserCodeHash
		if u.TOTPEnabled {
			us.TOTPSecret = u.TOTPSecret
		}
		for _, p := range u.Passkeys {
			us.Passkeys = append(us.Passkeys, config.PasskeySeed{ID: p.ID, Name: p.Name, PublicKey: slices.Clone(p.PublicKey),
				Alg: p.Alg, SignCount: p.SignCount, AAGUID: p.AAGUID, UserVerified: p.UserVerified, Backup: p.Backup, CreatedAt: p.CreatedAt})
		}
		return us
	}
	if u.PasswordHash != "" {
		us.Password = x.ref("The password of user "+u.Username, "USER", u.Username, "PASSWORD")
	}
	if u.CIBAUserCodeHash != "" {
		us.CIBAUserCode = x.ref("The CIBA user code of user "+u.Username, "USER", u.Username, "CIBA", "CODE")
	}
	return us
}

// clientSeed is the seed that gives c (the inverse of seedClient).
func clientSeed(c *store.Client, credentials bool, x *exportBuilder) config.ClientSeed {
	cs := config.ClientSeed{ClientID: c.ID, Name: c.Name, RedirectURIs: c.RedirectURIs,
		PostLogoutRedirectURIs: c.PostLogoutRedirectURIs, Public: c.Public, MFA: c.MFA, Fault: c.Fault, Consent: c.Consent,
		RequiredScopes: c.RequiredScopes, BackchannelLogoutURI: c.BackchannelLogoutURI,
		BackchannelLogoutSessionRequired: c.BackchannelLogoutSessionRequired, FrontchannelLogoutURI: c.FrontchannelLogoutURI,
		FrontchannelLogoutSessionRequired: c.FrontchannelLogoutSessionRequired, APIScopes: c.APIScopes, TokenExchange: c.TokenExchange,
		ImplicitIDToken: c.ImplicitIDToken, ImplicitAccessToken: c.ImplicitAccessToken, JWKS: c.JWKS, JWKSURI: c.JWKSURI,
		RequestURIs: c.RequestURIs, TokenEndpointAuthMethod: c.AuthMethod, FAPI: c.FAPI,
		RequireSignedRequestObject: c.RequireSignedRequestObject, RequirePushedAuthorizationRequests: c.RequirePushedAuthorizationRequests,
		DPoPBoundAccessTokens: c.DPoPBoundAccessTokens, DPoPNonce: c.DPoPNonce, TLSClientCertificateBoundAccessTokens: c.CertBoundTokens,
		IDTokenAlg: c.IDTokenAlg, AccessTokenAlg: c.AccessTokenAlg, AuthorizationAlg: c.AuthorizationAlg, UserinfoAlg: c.UserinfoAlg,
		IDTokenEncAlg: c.IDTokenEncAlg, IDTokenEncEnc: c.IDTokenEncEnc, AllowedOrigins: c.AllowedOrigins, AllowAnyOrigin: c.AllowAnyOrigin,
		EmptyGroups: c.EmptyGroups, ClaimsParameter: c.ClaimsParameter, BackchannelTokenDeliveryMode: c.BackchannelTokenDeliveryMode,
		BackchannelClientNotificationEndpoint: c.BackchannelClientNotificationEndpoint,
		BackchannelUserCodeParameter:          c.BackchannelUserCodeParameter, BackchannelAuthRequestSigningAlg: c.BackchannelAuthRequestSigningAlg}
	if t := c.TLSSubject; t != nil {
		switch t.Kind {
		case config.SubjectDN:
			cs.TLSClientAuthSubjectDN = t.Value
		case config.SANDNS:
			cs.TLSClientAuthSANDNS = t.Value
		case config.SANURI:
			cs.TLSClientAuthSANURI = t.Value
		case config.SANIP:
			cs.TLSClientAuthSANIP = t.Value
		case config.SANEmail:
			cs.TLSClientAuthSANEmail = t.Value
		}
	}
	switch {
	case c.Secret == "":
	case credentials:
		cs.ClientSecret = c.Secret
	default:
		cs.ClientSecret = x.ref("The secret of client "+c.ID, "CLIENT", c.ID, "SECRET")
	}
	return cs
}

// spSeed is the seed that gives sp (the inverse of seedSP).
func spSeed(sp *store.ServiceProvider) config.SPSeed {
	return config.SPSeed{EntityID: sp.EntityID, Name: sp.Name, ACSURLs: sp.ACSURLs, NameIDFormat: sp.NameIDFormat, MFA: sp.MFA,
		SignResponse: sp.SignResponse, Certificate: sp.Certificate, RequireSignedRequests: sp.RequireSignedRequests, Fault: sp.Fault,
		SLOURL: sp.SLOURL, SLOBinding: sp.SLOBinding, SLOSOAPURL: sp.SLOSOAPURL, EncryptAssertions: sp.EncryptAssertions,
		EncryptionCertificate: sp.EncryptionCertificate, EncryptionMethod: sp.EncryptionMethod, KeyTransport: sp.KeyTransport,
		EncryptNameID: sp.EncryptNameID, EncryptAttributes: sp.EncryptAttributes}
}

// targetSeed is the seed that gives t (the inverse of seedTarget).
func targetSeed(t *store.ProvisioningTarget, credentials bool, x *exportBuilder) config.ProvisioningSeed {
	ps := config.ProvisioningSeed{ID: t.ID, Name: t.Name, BaseURL: t.BaseURL, ScopeGroups: t.ScopeGroups,
		ProvisionGroups: t.ProvisionGroups, Deprovision: t.Deprovision, PatchStyle: t.PatchStyle, ExternalID: t.ExternalID,
		Fault: t.Fault, CycleInterval: t.CycleInterval}
	if t.Disabled {
		off := false
		ps.Enabled = &off
	}
	switch {
	case t.Token == "":
	case credentials:
		ps.Token = t.Token
	default:
		ps.Token = x.ref("The SCIM token of provisioning target "+t.ID, "SCIM", t.ID, "TOKEN")
	}
	return ps
}

// exportPage is the Export page's data: the variables a plain export
// refers to.
type exportPage struct {
	Vars []exportVar
}

// handleAdminExport is the Export page: what the file holds, the
// variables it needs, and the download form.
func (s *Server) handleAdminExport(w http.ResponseWriter, r *http.Request, sess *Session, u *store.User) {
	_, vars, err := s.exportConfig(exportOptions{})
	if err != nil {
		s.renderError(w, r, http.StatusInternalServerError, "Could not export the configuration", err.Error())
		return
	}
	s.render(w, 200, "admin_export", s.adminPage(r, sess, u, "export", "Export", exportPage{Vars: vars}))
}

// handleAdminExportFile is the download: the configuration as an
// attachment, with credentials when the form asks for them.
func (s *Server) handleAdminExportFile(w http.ResponseWriter, r *http.Request, _ *Session, _ *store.User) {
	s.writeExport(w, r, r.URL.Query().Get("credentials") != "")
}

// handleTestConfig is GET /test/config: the configuration itself, with
// credentials when credentials=true.
func (s *Server) handleTestConfig(w http.ResponseWriter, r *http.Request) {
	s.writeExport(w, r, r.URL.Query().Get("credentials") == "true")
}

// writeExport answers the configuration document as a config.json
// attachment that is never cached.
func (s *Server) writeExport(w http.ResponseWriter, r *http.Request, credentials bool) {
	doc, _, err := s.exportConfig(exportOptions{credentials: credentials})
	if err != nil {
		s.log.ErrorContext(r.Context(), "configuration export failed", "err", err)
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "server_error", "error_description": "the configuration could not be exported"})
		return
	}
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Content-Disposition", `attachment; filename="config.json"`)
	w.Header().Set("Cache-Control", "no-store")
	w.Write(doc)
}

// exportState adds a snapshot's state to c: the outages (with what is left
// of their counts), rate limits and lockout settings in force, and the
// snapshot block.
func (s *Server) exportState(c *config.Config, o exportOptions) error {
	c.Outages = nil
	for _, a := range s.listOutages() {
		out := a.Outage
		out.Endpoints = slices.Clone(a.Endpoints)
		if a.Remaining >= 0 {
			if a.Remaining == 0 {
				continue
			}
			n := a.Remaining
			out.Count = &n
		}
		c.Outages = append(c.Outages, out)
	}
	c.RateLimits = nil
	for _, r := range s.listRateLimits() {
		c.RateLimits = append(c.RateLimits, r.RateLimit)
	}
	c.Lockout = s.lockout.current()
	c.Snapshot = &config.Snapshot{Version: config.SnapshotVersion, Name: o.name, CreatedAt: s.now().UTC()}
	if o.sessions {
		raw, err := s.snapshotSessions()
		if err != nil {
			return err
		}
		c.Snapshot.Sessions = raw
	}
	return nil
}
