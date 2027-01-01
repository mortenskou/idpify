package server

import (
	"bytes"
	"cmp"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"
	"unicode"

	"github.com/mortenskou/idpify/internal/config"
	"github.com/mortenskou/idpify/internal/jose"
	"github.com/mortenskou/idpify/internal/saml"
	"github.com/mortenskou/idpify/internal/store"
	"github.com/mortenskou/idpify/internal/totp"
)

type option struct{ Value, Label string }

var (
	mfaOptions = []option{
		{store.MFAOptional, "Optional — ask for a second factor if the user has one"},
		{store.MFARequired, "Required — always require a second factor"},
		{store.MFANone, "None — password or passkey only"},
	}
	oidcFaults = []option{
		{"", "None — behave correctly"},
		{faultExpired, "Expired tokens"},
		{faultWrongAudience, "Wrong audience (aud)"},
		{faultWrongIssuer, "Wrong issuer (iss)"},
		{faultBadSignature, "Invalid signature"},
		{faultMissingNonce, "Missing nonce"},
		{faultWrongNonce, "Wrong nonce"},
		{faultUnknownKID, "Unknown key ID (kid not in the JWKS)"},
		{faultWrongHash, "Wrong at_hash/c_hash"},
		{faultAlgNone, "Unsigned tokens (alg none)"},
		{faultAlgHS256, "HS256 keyed with the public key (key confusion)"},
		{faultHS256Secret, "HS256 keyed with the client secret"},
		{faultWrongAlg, "Algorithm other than the client's"},
		{faultDPoPWrongJKT, "DPoP-bound to another key (wrong cnf.jkt)"},
		{faultDPoPNoCnf, "DPoP token type without cnf"},
		{faultMTLSWrongX5T, "Bound to another certificate (wrong cnf x5t#S256)"},
		{faultMTLSNoCnf, "Certificate-bound client's token without cnf"},
		{faultLogoutExpired, "Logout token expired"},
		{faultLogoutWrongAudience, "Logout token with wrong audience (aud)"},
		{faultLogoutWrongIssuer, "Logout token with wrong issuer (iss)"},
		{faultLogoutBadSignature, "Logout token with invalid signature"},
		{faultLogoutNonce, "Logout token with a nonce"},
		{faultJARMExpired, "JARM response expired"},
		{faultJARMWrongAudience, "JARM response with wrong audience (aud)"},
		{faultJARMWrongIssuer, "JARM response with wrong issuer (iss)"},
		{faultJARMBadSignature, "JARM response with invalid signature"},
		{faultJARMAlgNone, "JARM response unsigned (alg none)"},
		{faultAuthzNoIss, "Authorization response without iss"},
		{faultAuthzWrongIss, "Authorization response with wrong iss"},
		{faultIDTokenUnencrypted, "ID token not encrypted"},
		{faultIDTokenWrongKey, "ID token encrypted to another key"},
		{faultUserinfoUnsigned, "Userinfo as JSON, not signed"},
		{faultUserinfoBadSig, "Userinfo JWT with invalid signature"},
		{faultFrontchannelWrongIss, "Front-channel logout with wrong issuer (iss)"},
		{faultFrontchannelWrongSid, "Front-channel logout with unknown session (sid)"},
		{faultCIBAPingWrongToken, "CIBA ping with another bearer token"},
		{faultCIBAPingMissing, "CIBA ping never sent"},
	}
	samlFaults = []option{
		{saml.FaultNone, "None — behave correctly"},
		{saml.FaultExpired, "Expired assertion"},
		{saml.FaultWrongAudience, "Wrong audience"},
		{saml.FaultWrongIssuer, "Wrong issuer"},
		{saml.FaultBadSignature, "Invalid signature (tampered NameID)"},
		{saml.FaultUnsigned, "Unsigned response and assertion"},
	}
	nameIDOptions = []option{
		{saml.NameIDEmail, "Email address"},
		{saml.NameIDPersistent, "Persistent (user ID)"},
		{saml.NameIDTransient, "Transient (random per login)"},
		{saml.NameIDUnspecified, "Unspecified (username)"},
	}
)

func (s *Server) adminPage(r *http.Request, sess *Session, u *store.User, section, title string, d any) page {
	return page{Title: title, Section: section, User: u, Session: sess, Flash: flash(r), Warning: warning(r), D: d, ProvFailed: s.provisioningFailures(r), ProvLabel: provisioningLabel(r)}
}

// ---- dashboard ----

func (s *Server) handleAdminDashboard(w http.ResponseWriter, r *http.Request, sess *Session, u *store.User) {
	n := 0
	s.sessions.each(func(string, *Session) { n++ })
	iss := s.cfg.Issuer
	d := map[string]any{
		"Users": len(s.store.Users()), "Clients": len(s.store.Clients()), "SPs": len(s.store.SPs()), "Sessions": n,
		"Outages": len(s.listOutages()),
		"OIDC": []option{
			{iss + "/.well-known/openid-configuration", "Discovery"},
			{s.oidcIssuer, "Issuer"},
			{iss + "/authorize", "Authorization"},
			{iss + "/token", "Token"},
			{iss + "/userinfo", "Userinfo"},
			{iss + "/jwks", "JWKS"},
			{iss + "/logout", "End session"},
		},
		"Profile":     s.prof.label,
		"Emulating":   s.prof.name != config.ProfileNone,
		"ProfileRows": s.profileOverview(),
		"SAML": []option{
			{iss + "/saml/metadata", "Metadata"},
			{iss, "Entity ID"},
			{iss + "/saml/sso", "SSO (Redirect & POST)"},
			{iss + "/saml/slo", "Single Logout (Redirect & POST)"},
			{iss + "/saml/slo/soap", "Single Logout (SOAP)"},
		},
		"Cert":      base64.StdEncoding.EncodeToString(s.keys().current.certDER),
		"Keys":      keyIDs(s.keys()),
		"AlgKeys":   s.keys().algKeys(),
		"Rotation":  s.rotationView(s.keys()),
		"RPID":      s.cfg.WebAuthn.RPID,
		"Origins":   s.cfg.WebAuthn.Origins,
		"TestMode":  s.cfg.TestMode,
		"InMemory":  s.cfg.InMemory,
		"DataDir":   s.cfg.DataDir,
		"AdminName": s.cfg.Admin.Username,
		// The cost new hashes get; the default when not configured.
		"HashIterations": cmp.Or(s.cfg.HashIterations(), config.DefaultHashIterations),
		"HashLowered":    s.cfg.HashCostLowered(),
	}
	s.render(w, 200, "admin_dashboard", s.adminPage(r, sess, u, "dashboard", "Overview", d))
}

// ---- users ----

func (s *Server) handleAdminUsers(w http.ResponseWriter, r *http.Request, sess *Session, u *store.User) {
	s.render(w, 200, "admin_users", s.adminPage(r, sess, u, "users", "Users", s.store.Users()))
}

type userForm struct {
	Edit       *store.User
	IsNew      bool
	ClaimsJSON string
	Groups     string
	// LockedUntil is when the user's lockout ends (zero for not locked).
	LockedUntil time.Time
}

func (s *Server) handleAdminUserForm(w http.ResponseWriter, r *http.Request, sess *Session, u *store.User) {
	f := userForm{IsNew: true, Edit: &store.User{}}
	if id := r.PathValue("id"); id != "" {
		e, err := s.store.User(id)
		if err != nil {
			s.renderError(w, r, 404, "Not found", "No such user.")
			return
		}
		f = userForm{Edit: e, Groups: strings.Join(e.Groups, ", ")}
		if d := s.lockout.lockedFor(e.ID, s.now()); d > 0 {
			f.LockedUntil = s.now().Add(d)
		}
		if len(e.Claims) > 0 {
			// Without Go's HTML escaping, so the box shows R&D as typed
			// (the template escapes the text for HTML).
			var b strings.Builder
			enc := json.NewEncoder(&b)
			enc.SetEscapeHTML(false)
			enc.SetIndent("", "  ")
			_ = enc.Encode(e.Claims)
			f.ClaimsJSON = strings.TrimSuffix(b.String(), "\n")
		}
	}
	title := "New user"
	if !f.IsNew {
		title = f.Edit.Username
	}
	p := s.adminPage(r, sess, u, "users", title, f)
	if text, warn, ok := revokedMessage(r.URL.Query()); ok && !f.IsNew {
		if warn {
			p.Warning = text
		} else {
			p.Flash = text
		}
	}
	s.render(w, 200, "admin_user", p)
}

func (s *Server) handleAdminUserSave(w http.ResponseWriter, r *http.Request, sess *Session, admin *store.User) {
	id := r.PathValue("id")
	form := r.PostForm
	var claims map[string]any
	if c := strings.TrimSpace(form.Get("claims")); c != "" {
		if err := json.Unmarshal([]byte(c), &claims); err != nil {
			s.adminUserFormError(w, r, sess, admin, id, "Custom claims must be a JSON object: "+err.Error())
			return
		}
	}
	password := form.Get("password")
	cibaCode, removeCIBACode := form.Get("ciba_user_code"), form.Get("ciba_user_code_remove") == "on"
	if err := config.CheckCIBAUserCode(cibaCode); err != nil {
		s.adminUserFormError(w, r, sess, admin, id, fmt.Sprintf("CIBA user code must be at least %d characters. Enter a longer one, or leave it empty.", config.MinCIBAUserCode))
		return
	}
	totpSecret := strings.TrimSpace(form.Get("totp_secret"))
	if totpSecret != "" {
		if _, err := totp.DecodeSecret(totpSecret); err != nil {
			s.adminUserFormError(w, r, sess, admin, id, err.Error())
			return
		}
	}
	apply := func(x *store.User) error {
		if !x.Managed {
			x.Username = strings.TrimSpace(form.Get("username"))
			x.Admin = form.Get("admin") == "on"
			x.Disabled = form.Get("disabled") == "on"
		}
		x.Email = strings.TrimSpace(form.Get("email"))
		x.Name = strings.TrimSpace(form.Get("name"))
		x.Groups = splitList(form.Get("groups"))
		x.Claims = claims
		if !x.Managed {
			x.MFA = ""
			if form.Get("mfa_required") == "on" {
				x.MFA = store.MFARequired
			}
		}
		if password != "" {
			if x.Managed {
				return errors.New("the config-managed admin's password is set in the config file")
			}
			h, err := s.hashPassword(password)
			if err != nil {
				return err
			}
			x.PasswordHash = h
		}
		if totpSecret != "" {
			x.TOTPSecret, x.TOTPEnabled, x.TOTPLastStep, x.TOTPEnrolledAt = totpSecret, true, 0, s.now().UTC()
		}
		switch {
		case removeCIBACode:
			x.CIBAUserCodeHash = ""
		case cibaCode != "":
			h, err := s.hashPassword(cibaCode)
			if err != nil {
				return err
			}
			x.CIBAUserCodeHash = h
		}
		return nil
	}
	if id == "" {
		nu := &store.User{}
		if err := apply(nu); err != nil {
			s.adminUserFormError(w, r, sess, admin, id, err.Error())
			return
		}
		created, err := s.store.CreateUser(nu)
		if err != nil {
			if errors.Is(err, store.ErrExists) {
				err = errors.New("a user with that username already exists")
			}
			s.adminUserFormError(w, r, sess, admin, id, err.Error())
			return
		}
		s.redirectProvisioned(w, r, "/admin/users/"+created.ID, "created", s.provisionUser(r.Context(), trigUserCreated, created.ID))
		return
	}
	if id == admin.ID && form.Get("admin") != "on" && !admin.Managed {
		s.adminUserFormError(w, r, sess, admin, id, "You can't remove your own admin access.")
		return
	}
	updated, err := s.store.UpdateUser(id, apply)
	if err != nil {
		if errors.Is(err, store.ErrExists) {
			err = errors.New("a user with that username already exists")
		}
		s.adminUserFormError(w, r, sess, admin, id, err.Error())
		return
	}
	if updated.Disabled {
		s.revokeUserSessions(r.Context(), id, false)
	}
	if password != "" {
		s.revokeOnPasswordChange(id, false)
		// An administrator setting their own password keeps this session.
		keep := ""
		if id == admin.ID {
			keep = sess.ID
		}
		s.endPasswordSessions(r.Context(), id, keep)
	}
	s.redirectProvisioned(w, r, "/admin/users/"+id, "saved", s.provisionUser(r.Context(), trigUserUpdated, id))
}

// redirectProvisioned redirects after a user change with msg, or, when a
// provisioning request for it failed, with a message saying the change was
// saved and the IDs of the targets that failed; else, when a target in
// quarantine held it back, with the IDs of those targets.
func (s *Server) redirectProvisioned(w http.ResponseWriter, r *http.Request, path, msg string, out []scimOutcome) {
	if failed := failedTargets(out); len(failed) > 0 {
		http.Redirect(w, r, path+"?"+url.Values{"msg": {"saved-provisioning-failed"}, "failed": {strings.Join(failed, ",")}}.Encode(), http.StatusSeeOther)
		return
	}
	if held := heldTargets(out); len(held) > 0 {
		http.Redirect(w, r, path+"?"+url.Values{"msg": {"saved-provisioning-held"}, "held": {strings.Join(held, ",")}}.Encode(), http.StatusSeeOther)
		return
	}
	redirectMsg(w, r, path, msg)
}

func (s *Server) adminUserFormError(w http.ResponseWriter, r *http.Request, sess *Session, admin *store.User, id, msg string) {
	f := userForm{IsNew: id == "", Edit: &store.User{}, ClaimsJSON: r.PostForm.Get("claims"), Groups: r.PostForm.Get("groups")}
	if id != "" {
		if e, err := s.store.User(id); err == nil {
			f.Edit = e
		}
	}
	f.Edit.Username, f.Edit.Email, f.Edit.Name = r.PostForm.Get("username"), r.PostForm.Get("email"), r.PostForm.Get("name")
	p := s.adminPage(r, sess, admin, "users", "Edit user", f)
	p.Error, p.Flash = msg, ""
	s.render(w, 400, "admin_user", p)
}

func (s *Server) handleAdminUserDelete(w http.ResponseWriter, r *http.Request, sess *Session, admin *store.User) {
	id := r.PathValue("id")
	if id == admin.ID {
		s.renderError(w, r, 400, "Not allowed", "You can't delete your own account.")
		return
	}
	if err := s.store.DeleteUser(id); err != nil {
		s.renderError(w, r, 400, "Could not delete", err.Error())
		return
	}
	s.revokeUserSessions(r.Context(), id, true)
	s.redirectProvisioned(w, r, "/admin/users", "deleted", s.provisionUser(r.Context(), trigUserDeleted, id))
}

func (s *Server) handleAdminUserResetMFA(w http.ResponseWriter, r *http.Request, sess *Session, admin *store.User) {
	id := r.PathValue("id")
	if _, err := s.store.UpdateUser(id, func(x *store.User) error {
		x.TOTPSecret, x.TOTPEnabled, x.TOTPLastStep, x.TOTPEnrolledAt, x.Passkeys = "", false, 0, time.Time{}, nil
		return nil
	}); err != nil {
		s.renderError(w, r, 400, "Could not reset", err.Error())
		return
	}
	s.endUserFlows(id)
	redirectMsg(w, r, "/admin/users/"+id, "mfa-reset")
}

func (s *Server) handleAdminUserPasskeyDelete(w http.ResponseWriter, r *http.Request, sess *Session, admin *store.User) {
	id := r.PathValue("id")
	if err := s.removePasskey(id, r.PathValue("pk")); err != nil {
		s.storeError(w, r, err, "No such passkey.")
		return
	}
	redirectMsg(w, r, "/admin/users/"+id, "passkey-removed")
}

// revokeUserSessions ends every session of a user who was disabled or
// deleted (deleted true) and notifies each one's clients over the back
// channel and its SAML providers over SOAP (endSessionNotify), all sessions
// in parallel. It also ends the user's tokens
// (endUserTokens): opaque access tokens always, refresh tokens for a
// deleted user and, unless the profile keeps them (reenableKeepsRefresh),
// for a disabled one.
func (s *Server) revokeUserSessions(ctx context.Context, userID string, deleted bool) {
	var ids []string
	s.sessions.each(func(k string, x *Session) {
		if x.UserID == userID {
			ids = append(ids, k)
		}
	})
	s.endUserFlows(userID)
	this := func(id string) bool { return id == userID }
	endRefresh := this
	if !deleted && s.prof.reenableKeepsRefresh {
		endRefresh = nil
	}
	s.endUserTokens(this, endRefresh)
	var wg sync.WaitGroup
	for _, k := range ids {
		if sess, ok := s.sessions.take(k); ok {
			wg.Go(func() { s.endSessionNotify(ctx, sess) })
		}
	}
	wg.Wait()
}

// endUserTokens ends the tokens of disabled or deleted users: the opaque
// access tokens of the users endOpaque names are dropped, and the refresh
// grants of those endRefresh names (nil for none) are marked UserEnded for
// good (kept, so a refresh can still name the user disabled or deleted).
// Both go through the caches' saving methods.
func (s *Server) endUserTokens(endOpaque, endRefresh func(userID string) bool) {
	s.issuing.Lock()
	defer s.issuing.Unlock()
	var rts, ats []string
	s.refresh.each(func(k string, g *refreshGrant) {
		if endRefresh != nil && g.UserID != "" && !g.UserEnded && endRefresh(g.UserID) {
			rts = append(rts, k)
		}
	})
	s.opaque.each(func(k string, g *opaqueGrant) {
		if g.UserID != "" && endOpaque(g.UserID) {
			ats = append(ats, k)
		}
	})
	for _, k := range rts {
		s.refresh.update(k, func(g *refreshGrant) { g.UserEnded = true })
	}
	for _, k := range ats {
		s.opaque.del(k)
	}
}

// ---- OIDC clients ----

func (s *Server) handleAdminClients(w http.ResponseWriter, r *http.Request, sess *Session, u *store.User) {
	s.render(w, 200, "admin_clients", s.adminPage(r, sess, u, "clients", "OIDC clients", s.store.Clients()))
}

type clientForm struct {
	C          *store.Client
	IsNew      bool
	MFAOptions []option
	Faults     []option
	// Algs are the algorithms of the access token select, IDAlgs those of
	// the ID token select (which may add HS256).
	Algs, IDAlgs []option
	// UserinfoAlgs, EncAlgs and EncEncs are the userinfo and ID token
	// encryption selects, each starting with its empty choice.
	UserinfoAlgs, EncAlgs, EncEncs []option
	TryURL                         string
	// Type is the client type select's value, ClientTypes its options;
	// JWKS is the public keys field.
	Type, JWKS  string
	ClientTypes []option
	// MTLS shows the mutual TLS settings (tls.client_certificates);
	// SubjectKinds are the certificate subject select's options, Subject
	// the stored subject (empty kind and value for none).
	MTLS         bool
	SubjectKinds []option
	Subject      store.TLSSubject
	// FaultProfile names the profile the stored fault needs when the
	// server runs another one.
	FaultProfile string
	// DeliveryModes are the CIBA token delivery modes, CIBASigningAlgs the
	// choices for signed CIBA requests.
	DeliveryModes, CIBASigningAlgs []option
	// KeysFetch is the last fetch from the client's jwks_uri, nil for none.
	KeysFetch *jwksStatus
	// FAPIOptions are the FAPI 2.0 select's choices, ClaimsOptions the
	// claims parameter select's.
	FAPIOptions, ClaimsOptions []option
}

// deliveryModes are the CIBA token delivery modes on the client form; ""
// is poll.
var deliveryModes = []option{
	{"", "Poll — the app polls the token endpoint (default)"},
	{config.CIBAPing, "Ping — the app is notified, then polls"},
}

// cibaSigningAlgs are the choices for signed CIBA requests: none, or a
// client JWT algorithm.
var cibaSigningAlgs = func() []option {
	o := []option{{"", "Not required"}}
	for _, a := range jose.ClientAlgs {
		o = append(o, option{a, a})
	}
	return o
}()

// Client types on the admin form.
const (
	typeConfidential = "confidential"
	typePublic       = "public"
)

var clientTypes = []option{
	{Value: typeConfidential, Label: "Confidential (client secret)"},
	{Value: typePublic, Label: "Public (no secret, PKCE)"},
	{Value: config.AuthPrivateKeyJWT, Label: "Private key JWT"},
	{Value: config.AuthClientSecretJWT, Label: "Client secret JWT"},
}

// mtlsTypes are the client types offered with tls.client_certificates
// (tls_client_auth only with tls.client_ca).
var mtlsTypes = []option{
	{Value: config.AuthTLSClient, Label: "TLS client certificate from a CA (tls_client_auth)"},
	{Value: config.AuthSelfSignedTLSClient, Label: "Self-signed TLS client certificate"},
}

// subjectKinds label the certificate subject select.
var subjectKinds = []option{
	{Value: config.SubjectDN, Label: "Subject DN"},
	{Value: config.SANDNS, Label: "DNS name (SAN)"},
	{Value: config.SANURI, Label: "URI (SAN)"},
	{Value: config.SANIP, Label: "IP address (SAN)"},
	{Value: config.SANEmail, Label: "Email address (SAN)"},
}

// clientTypeOptions are the client type select's options on this server.
func (s *Server) clientTypeOptions() []option {
	out := slices.Clone(clientTypes)
	if s.cfg.TLS.ClientCertificates {
		if s.cfg.TLS.ClientCA != "" {
			out = append(out, mtlsTypes[0])
		}
		out = append(out, mtlsTypes[1])
	}
	return out
}

// algLabels describe the signing algorithms on the client form.
var algLabels = map[string]string{
	jose.RS256: "RS256 (default)",
	jose.PS256: "PS256 — RSA-PSS",
	jose.ES256: "ES256 — ECDSA P-256",
	jose.RS384: "RS384 — RSA SHA-384",
	jose.RS512: "RS512 — RSA SHA-512",
	jose.ES384: "ES384 — ECDSA P-384",
	jose.EdDSA: "EdDSA — Ed25519",
	jose.HS256: "HS256 — HMAC with the client secret",
}

// algOptions are the algorithms a client's access tokens may use, as
// select options, and idAlgOptions those of its ID tokens (with HS256 when
// it is enabled and the profile has it).
func (s *Server) algOptions() []option   { return algOptionsOf(s.cfg.ClientAlgorithms()) }
func (s *Server) idAlgOptions() []option { return algOptionsOf(s.cfg.IDTokenAlgorithms()) }

// The ID token encryption selects.
var (
	encAlgOptions = []option{{"", "Not encrypted"}, {jose.JWERSAOAEP, "RSA-OAEP"}, {jose.JWERSAOAEP256, "RSA-OAEP-256"}}
	encEncOptions = []option{{"", "A128CBC-HS256 (default)"}, {jose.EncA256CBCHS512, "A256CBC-HS512"}, {jose.EncA128GCM, "A128GCM"}, {jose.EncA256GCM, "A256GCM"}}
)

func algOptionsOf(algs []string) []option {
	var out []option
	for _, a := range algs {
		out = append(out, option{a, algLabels[a]})
	}
	return out
}

// needsLongSecret reports whether c keys HS256 with its secret, which then
// needs at least config.MinSecretJWTLength characters.
func needsLongSecret(c *store.Client) bool {
	return c.AuthMethod == config.AuthClientSecretJWT || c.IDTokenAlg == jose.HS256
}

// upperFirst capitalises the first letter of a message for the form.
func upperFirst(msg string) string {
	if msg == "" {
		return msg
	}
	return strings.ToUpper(msg[:1]) + msg[1:]
}

// newClientForm fills the form for a stored client.
func (s *Server) newClientForm(c *store.Client, isNew bool) clientForm {
	f := clientForm{C: c, IsNew: isNew, MFAOptions: mfaOptions, Faults: append(slices.Clone(oidcFaults), s.prof.faults...),
		Type: clientType(c), ClientTypes: s.clientTypeOptions(), Algs: s.algOptions(), IDAlgs: s.idAlgOptions(),
		MTLS: s.cfg.TLS.ClientCertificates, SubjectKinds: subjectKinds,
		UserinfoAlgs:  append([]option{{"", "JSON (not signed)"}}, s.algOptions()...),
		EncAlgs:       encAlgOptions,
		EncEncs:       encEncOptions,
		DeliveryModes: deliveryModes, CIBASigningAlgs: cibaSigningAlgs, FAPIOptions: fapiOptions, ClaimsOptions: claimsParameterOptions}
	// A stored fault of another profile (saved before a profile switch)
	// stays selected, with a warning that it does nothing here.
	if p := config.FaultProfile(c.Fault); p != "" && p != s.prof.name {
		if o := slices.IndexFunc(profiles[p].faults, func(o option) bool { return o.Value == c.Fault }); o >= 0 {
			f.Faults = append(f.Faults, profiles[p].faults[o])
		}
		f.FaultProfile = p
	}
	if c.TLSSubject != nil {
		f.Subject = *c.TLSSubject
	}
	var b bytes.Buffer
	if len(c.JWKS) > 0 && json.Indent(&b, c.JWKS, "", "  ") == nil {
		f.JWKS = b.String()
	}
	if !isNew {
		f.KeysFetch = s.jwksStatus(c)
	}
	return f
}

func clientType(c *store.Client) string {
	switch {
	case c.AuthMethod == config.AuthPrivateKeyJWT, c.AuthMethod == config.AuthClientSecretJWT, config.IsMTLSMethod(c.AuthMethod):
		return c.AuthMethod
	case c.Public:
		return typePublic
	}
	return typeConfidential
}

func (s *Server) handleAdminClientForm(w http.ResponseWriter, r *http.Request, sess *Session, u *store.User) {
	f := s.newClientForm(&store.Client{MFA: store.MFAOptional}, true)
	if id := r.PathValue("id"); id != "" {
		c, err := s.store.Client(id)
		if err != nil {
			s.renderError(w, r, 404, "Not found", "No such client.")
			return
		}
		f = s.newClientForm(c, false)
		if len(c.RedirectURIs) > 0 {
			q := url.Values{"client_id": {c.ID}, "redirect_uri": {c.RedirectURIs[0]}, "response_type": {"code"},
				"scope": {"openid profile email"}, "state": {"test"}, "nonce": {"test"}}
			f.TryURL = s.cfg.Issuer + "/authorize?" + q.Encode()
		}
	}
	title := "New OIDC client"
	if !f.IsNew {
		title = displayName(f.C.Name, f.C.ID)
	}
	s.render(w, 200, "admin_client", s.adminPage(r, sess, u, "clients", title, f))
}

func (s *Server) handleAdminClientSave(w http.ResponseWriter, r *http.Request, sess *Session, u *store.User) {
	id := r.PathValue("id")
	form := r.PostForm
	c := &store.Client{
		ID: strings.TrimSpace(form.Get("client_id")), Name: strings.TrimSpace(form.Get("name")),
		RedirectURIs: splitList(form.Get("redirect_uris")), PostLogoutRedirectURIs: splitList(form.Get("post_logout_redirect_uris")),
		Public: form.Get("public") == "on", MFA: normalizePolicy(form.Get("mfa")), Fault: form.Get("fault"),
		Consent:                               form.Get("consent") == "on",
		RequiredScopes:                        strings.FieldsFunc(form.Get("required_scopes"), func(r rune) bool { return r == ',' || unicode.IsSpace(r) }),
		BackchannelLogoutURI:                  strings.TrimSpace(form.Get("backchannel_logout_uri")),
		BackchannelLogoutSessionRequired:      form.Get("backchannel_logout_session_required") == "on",
		FrontchannelLogoutURI:                 strings.TrimSpace(form.Get("frontchannel_logout_uri")),
		FrontchannelLogoutSessionRequired:     form.Get("frontchannel_logout_session_required") == "on",
		APIScopes:                             splitList(form.Get("api_scopes")),
		TokenExchange:                         form.Get("token_exchange") == "on",
		ImplicitIDToken:                       form.Get("implicit_id_token") == "on",
		ImplicitAccessToken:                   form.Get("implicit_access_token") == "on",
		RequireSignedRequestObject:            form.Get("require_signed_request_object") == "on",
		RequirePushedAuthorizationRequests:    form.Get("require_pushed_authorization_requests") == "on",
		FAPI:                                  form.Get("fapi"),
		DPoPBoundAccessTokens:                 form.Get("dpop_bound_access_tokens") == "on",
		DPoPNonce:                             form.Get("dpop_nonce") == "on",
		CertBoundTokens:                       form.Get("tls_client_certificate_bound_access_tokens") == "on",
		IDTokenAlg:                            normalizeAlg(form.Get("id_token_signed_response_alg")),
		AccessTokenAlg:                        normalizeAlg(form.Get("access_token_signed_response_alg")),
		AuthorizationAlg:                      normalizeAlg(form.Get("authorization_signed_response_alg")),
		UserinfoAlg:                           form.Get("userinfo_signed_response_alg"),
		IDTokenEncAlg:                         form.Get("id_token_encrypted_response_alg"),
		IDTokenEncEnc:                         form.Get("id_token_encrypted_response_enc"),
		BackchannelClientNotificationEndpoint: strings.TrimSpace(form.Get("backchannel_client_notification_endpoint")),
		AllowedOrigins:                        splitList(form.Get("allowed_origins")),
		AllowAnyOrigin:                        form.Get("allow_any_origin") == "on",
		EmptyGroups:                           form.Get("empty_groups") == "on",
		ClaimsParameter:                       form.Get("claims_parameter"),
		BackchannelUserCodeParameter:          form.Get("backchannel_user_code_parameter") == "on",
		BackchannelAuthRequestSigningAlg:      form.Get("backchannel_authentication_request_signing_alg"),
	}
	if c.IDTokenEncAlg == "" {
		c.IDTokenEncEnc = "" // the select keeps its value when encryption is off
	}
	mode := form.Get("backchannel_token_delivery_mode")
	c.BackchannelTokenDeliveryMode = normalizeDeliveryMode(mode)
	// The type select; a form without one (an older page, a script) has
	// the public checkbox.
	typ := form.Get("type")
	if typ == "" {
		typ = typeConfidential
		if form.Get("public") == "on" {
			typ = typePublic
		}
	}
	c.Public = typ == typePublic
	if typ == config.AuthPrivateKeyJWT || typ == config.AuthClientSecretJWT || config.IsMTLSMethod(typ) {
		c.AuthMethod = typ
	}
	// The certificate subject belongs to tls_client_auth only; the form
	// sends its select whatever the type.
	if v := strings.TrimSpace(form.Get("tls_subject_value")); typ == config.AuthTLSClient && v != "" {
		c.TLSSubject = &store.TLSSubject{Kind: form.Get("tls_subject_kind"), Value: v}
	}
	jwksText := strings.TrimSpace(form.Get("jwks"))
	c.JWKSURI = strings.TrimSpace(form.Get("jwks_uri"))
	c.RequestURIs = strings.Fields(form.Get("request_uris"))
	storedFault := ""
	if id != "" {
		old, err := s.store.Client(id)
		if err != nil {
			s.renderError(w, r, 404, "Not found", "No such client.")
			return
		}
		c.ID, c.Secret, c.Registration = old.ID, old.Secret, old.Registration
		storedFault = old.Fault
	}
	if c.Public || c.AuthMethod == config.AuthPrivateKeyJWT || config.IsMTLSMethod(c.AuthMethod) {
		c.Secret = ""
	} else if c.Secret == "" || needsLongSecret(c) && len(c.Secret) < config.MinSecretJWTLength {
		// A client secret JWT client and a client with HS256 ID tokens
		// key HS256 with the secret, which needs 256 bits: a shorter one
		// is replaced, and the page shows the new one.
		c.Secret = store.RandomToken(32)
	}
	errMsg := s.checkClient(c, typ, jwksText, mode, storedFault)
	if c.Registration != nil {
		// What registration reads return follows the type.
		switch {
		case c.Public:
			c.Registration.AuthMethod = authNone
		case c.AuthMethod != "":
			c.Registration.AuthMethod = c.AuthMethod
		case c.Registration.AuthMethod != authPost:
			c.Registration.AuthMethod = authBasic
		}
	}
	if errMsg == "" {
		if err := s.store.PutClient(c, id == ""); err != nil {
			errMsg = err.Error()
			if errors.Is(err, store.ErrExists) {
				errMsg = "A client with that client_id already exists."
			}
		}
	}
	if errMsg != "" {
		f := s.newClientForm(c, id == "")
		f.Type, f.JWKS = typ, jwksText
		p := s.adminPage(r, sess, u, "clients", "OIDC client", f)
		p.Error, p.Flash = errMsg, ""
		s.render(w, 400, "admin_client", p)
		return
	}
	msg := "saved"
	if id == "" {
		msg = "created"
	}
	redirectMsg(w, r, "/admin/clients/"+url.PathEscape(c.ID), msg)
}

// checkClient checks a client's settings as the admin form and the test
// API set them, and returns the message for the first problem found last
// (the form's order), or "". typ is the client type (the form's select),
// jwksText a pasted JWK set (it sets c.JWKS when valid), mode the CIBA
// delivery mode as given, and storedFault the fault the client had.
func (s *Server) checkClient(c *store.Client, typ, jwksText, mode, storedFault string) string {
	errMsg := ""
	// A fault of another profile can stay as stored (it then does
	// nothing), but not be newly chosen.
	if p := config.FaultProfile(c.Fault); p != "" && p != s.prof.name && c.Fault != storedFault {
		errMsg = fmt.Sprintf("The fault %s needs the %s emulation profile (emulate.profile %q). Choose another fault, or run the server with that profile.", c.Fault, profiles[p].label, p)
	}
	for _, ru := range append(slicesClone(c.RedirectURIs), c.PostLogoutRedirectURIs...) {
		if !validRedirectURI(ru) {
			errMsg = fmt.Sprintf("%q is not a valid absolute URI without a fragment.", ru)
		}
	}
	if err := config.CheckRequestURIs(c.RequestURIs); err != nil {
		errMsg = "Request object URLs: " + strings.TrimPrefix(err.Error(), "request_uris: ") + "."
	}
	if !config.ValidBackchannelLogoutURI(c.BackchannelLogoutURI) {
		errMsg = "Back-channel logout URI must be an absolute http or https URL without a fragment."
	}
	if !config.ValidFrontchannelLogoutURI(c.FrontchannelLogoutURI) {
		errMsg = "Front-channel logout URI must be an absolute http or https URL with a plain host name or IP address, without user info or a fragment."
	}
	if origins, err := config.CheckAllowedOrigins(c.AllowedOrigins, c.AllowAnyOrigin); err != nil {
		errMsg = allowedOriginsMessage(err)
	} else {
		c.AllowedOrigins = origins
	}
	if err := config.CheckRequiredScopes(c.RequiredScopes); err != nil {
		errMsg = "Required scopes: " + err.Error() + "."
	}
	if err := config.CheckAPIScopes(c.APIScopes); err != nil {
		errMsg = "API scopes: " + err.Error() + ". Use names without spaces or /, separated by commas."
	}
	if c.TokenExchange && c.Public {
		errMsg = "Token exchange needs a confidential client. Turn off Public client or token exchange."
	}
	if err := config.CheckClaimsParameter(c.ClaimsParameter); err != nil {
		errMsg = "Claims parameter: " + err.Error() + ". Choose one from the list."
	}
	c.ClaimsParameter = normalizeClaimsParameter(c.ClaimsParameter)
	if err := config.CheckCIBADelivery(mode, c.BackchannelClientNotificationEndpoint); err != nil {
		switch {
		case mode != "" && mode != config.CIBAPoll && mode != config.CIBAPing:
			errMsg = "CIBA delivery mode: choose Poll or Ping from the list."
		case mode == config.CIBAPing && c.BackchannelClientNotificationEndpoint == "":
			errMsg = "A ping client needs a CIBA notification endpoint. Enter the URL the app is notified at, or choose Poll."
		default:
			errMsg = "CIBA notification endpoint must be an absolute http or https URL without a fragment."
		}
	}
	for _, a := range [][3]string{{"ID token algorithm", "id_token_signed_response_alg", c.IDTokenAlg}, {"Access token algorithm", "access_token_signed_response_alg", c.AccessTokenAlg}, {"Authorization response algorithm", "authorization_signed_response_alg", c.AuthorizationAlg}, {"Userinfo algorithm", "userinfo_signed_response_alg", c.UserinfoAlg}} {
		switch {
		case !s.cfg.AlgorithmEnabled(a[2]):
			errMsg = fmt.Sprintf("%s %s is not enabled. Choose one of %s, or enable it in signing.algorithms.", a[0], a[2], strings.Join(s.cfg.SigningAlgorithms(), ", "))
		case a[2] == jose.HS256:
			if err := s.cfg.CheckClientAlg(a[1], a[2]); err != nil {
				errMsg = fmt.Sprintf("%s: %s.", a[0], err)
			}
		case !slices.Contains(s.cfg.ClientAlgorithms(), algOr(a[2])):
			errMsg = fmt.Sprintf("%s %s is not available under the %s profile, which signs with RS256 only. Choose RS256.", a[0], a[2], s.cfg.Profile())
		}
	}
	// The form has replaced a secret too short for HS256 by now; the test
	// API keeps the stored one.
	if err := config.CheckClientSecretAlgs(c.Public, c.AuthMethod, c.Secret, c.IDTokenAlg, c.Fault); err != nil {
		errMsg = upperFirst(err.Error()) + "."
	}
	switch {
	case !slices.ContainsFunc(s.clientTypeOptions(), func(o option) bool { return o.Value == typ }):
		errMsg = "Choose a client type from the list."
	case jwksText != "" && c.JWKSURI != "":
		errMsg = "Public keys: enter either the JWK set or the URL it is fetched from, not both."
	case c.JWKSURI != "" && !config.ValidJWKSURI(c.JWKSURI):
		errMsg = "Public keys URL must be an absolute http or https URL without user info or a fragment."
	case c.JWKSURI != "":
	case jwksText != "":
		ks, err := jose.ParseClientKeys([]byte(jwksText))
		if err != nil {
			errMsg = "Public keys: " + err.Error() + "."
		} else {
			c.JWKS = ks.JSON()
		}
	case c.AuthMethod == config.AuthPrivateKeyJWT:
		errMsg = "A private key JWT client needs at least one public key. Paste its JWK set into Public keys, or enter the URL it is fetched from."
	}
	if errMsg == "" {
		m := config.ClientMTLS{Public: c.Public, AuthMethod: c.AuthMethod, Secret: c.Secret, HasKeys: len(c.JWKS) > 0 || jwksText != "" || c.JWKSURI != "",
			BoundTokens: c.CertBoundTokens, Subjects: map[string]string{}}
		if c.TLSSubject != nil {
			m.Subjects[c.TLSSubject.Kind] = c.TLSSubject.Value
		}
		if err := s.cfg.CheckClientMTLS(m); err != nil {
			errMsg = "TLS client certificate: " + err.Error() + "."
			if strings.Contains(err.Error(), "RFC 4514") {
				errMsg += " Write the subject like CN=my-app,O=Example, the most specific part first."
			}
		}
	}
	if errMsg == "" && config.CheckCIBASigningAlg(c.BackchannelAuthRequestSigningAlg, c.JWKS, c.JWKSURI) != nil {
		errMsg = "Signed CIBA requests need the client's public keys to verify them with. Add them under Public keys, or choose Not required."
		if !slices.Contains(jose.ClientAlgs, c.BackchannelAuthRequestSigningAlg) {
			errMsg = "Signed CIBA requests: choose an algorithm from the list."
		}
	}
	if errMsg == "" {
		if err := config.CheckIDTokenEncryption(c.IDTokenEncAlg, c.IDTokenEncEnc, c.JWKS, c.JWKSURI); err != nil {
			errMsg = "ID token encryption: " + err.Error() + "."
			if strings.Contains(err.Error(), "encryption key") {
				errMsg = `ID token encryption needs the client's encryption key. Add an RSA key with "use": "enc" to Public keys, or enter the URL its keys are fetched from.`
			}
		}
	}
	if errMsg == "" {
		if err := s.checkFAPI(c); err != nil {
			errMsg = "FAPI " + strings.TrimPrefix(err.Error(), "fapi ") + "."
		}
	}
	if len(c.RedirectURIs) == 0 {
		errMsg = "At least one redirect URI is required."
	}
	return errMsg
}

// allowedOriginsMessage is the admin form's error for a refused entry of
// Allowed origins.
func allowedOriginsMessage(err error) string {
	var oe *config.OriginError
	if !errors.As(err, &oe) {
		return "Allowed origins: " + err.Error() + "."
	}
	if oe.NeedsAnyOrigin {
		return fmt.Sprintf("Allowed origins: %q allows every origin. Turn on Allow any origin, or remove it.", oe.Value)
	}
	return fmt.Sprintf("Allowed origins: %q is not an origin (%v). Write it as scheme://host[:port] without a path, for example http://localhost:5173.", oe.Value, oe.Reason)
}

func slicesClone(v []string) []string { return append([]string(nil), v...) }

func (s *Server) handleAdminClientDelete(w http.ResponseWriter, r *http.Request, sess *Session, u *store.User) {
	if err := s.store.DeleteClient(r.PathValue("id")); err != nil {
		s.storeError(w, r, err, "No such client.")
		return
	}
	s.revokeClientGrants(r.PathValue("id"))
	redirectMsg(w, r, "/admin/clients", "deleted")
}

func (s *Server) handleAdminClientRotate(w http.ResponseWriter, r *http.Request, sess *Session, u *store.User) {
	id := r.PathValue("id")
	c, err := s.store.Client(id)
	if err != nil || c.Public || c.AuthMethod == config.AuthPrivateKeyJWT {
		s.renderError(w, r, 400, "Not possible", "Only confidential clients with a client secret have a secret to rotate.")
		return
	}
	c.Secret = store.RandomToken(32)
	if err := s.store.PutClient(c, false); err != nil {
		s.storeError(w, r, err, "No such client.")
		return
	}
	redirectMsg(w, r, "/admin/clients/"+url.PathEscape(id), "rotated")
}

// ---- SAML service providers ----

func (s *Server) handleAdminSPs(w http.ResponseWriter, r *http.Request, sess *Session, u *store.User) {
	s.render(w, 200, "admin_sps", s.adminPage(r, sess, u, "sps", "SAML service providers", s.store.SPs()))
}

type spForm struct {
	SP            *store.ServiceProvider
	IsNew         bool
	Key           string
	ACS           string
	MFAOptions    []option
	Faults        []option
	NameIDs       []option
	EncMethods    []option
	KeyTransports []option
	Metadata      string
}

func toOptions(v [][2]string) []option {
	out := make([]option, len(v))
	for i, o := range v {
		out[i] = option{o[0], o[1]}
	}
	return out
}

func (s *Server) spFormFor(sp *store.ServiceProvider, isNew bool) spForm {
	return spForm{SP: sp, IsNew: isNew, Key: store.SPKey(sp.EntityID), ACS: strings.Join(sp.ACSURLs, "\n"),
		MFAOptions: mfaOptions, Faults: samlFaults, NameIDs: nameIDOptions,
		EncMethods: toOptions(saml.EncryptionMethods), KeyTransports: toOptions(saml.KeyTransports)}
}

func (s *Server) spFromKey(key string) (*store.ServiceProvider, error) {
	b, err := base64.RawURLEncoding.DecodeString(key)
	if err != nil {
		return nil, store.ErrNotFound
	}
	return s.store.SP(string(b))
}

func (s *Server) handleAdminSPForm(w http.ResponseWriter, r *http.Request, sess *Session, u *store.User) {
	f := s.spFormFor(&store.ServiceProvider{MFA: store.MFAOptional, NameIDFormat: saml.NameIDEmail}, true)
	title := "New service provider"
	if key := r.PathValue("key"); key != "" {
		sp, err := s.spFromKey(key)
		if err != nil {
			s.renderError(w, r, 404, "Not found", "No such service provider.")
			return
		}
		f = s.spFormFor(sp, false)
		title = displayName(sp.Name, sp.EntityID)
	}
	s.render(w, 200, "admin_sp", s.adminPage(r, sess, u, "sps", title, f))
}

func (s *Server) handleAdminSPSave(w http.ResponseWriter, r *http.Request, sess *Session, u *store.User) {
	key := r.PathValue("key")
	form := r.PostForm
	sp := &store.ServiceProvider{
		EntityID: strings.TrimSpace(form.Get("entity_id")), Name: strings.TrimSpace(form.Get("name")),
		ACSURLs: splitList(form.Get("acs_urls")), NameIDFormat: form.Get("nameid_format"), MFA: normalizePolicy(form.Get("mfa")),
		SignResponse: form.Get("sign_response") == "on", Certificate: strings.TrimSpace(form.Get("certificate")),
		RequireSignedRequests: form.Get("require_signed_requests") == "on", Fault: form.Get("fault"),
		SLOURL: strings.TrimSpace(form.Get("slo_url")), SLOBinding: normalizeBinding(form.Get("slo_binding")),
		SLOSOAPURL:        strings.TrimSpace(form.Get("slo_soap_url")),
		EncryptAssertions: form.Get("encrypt_assertions") == "on", EncryptionCertificate: strings.TrimSpace(form.Get("encryption_certificate")),
		EncryptionMethod: normalizeEncMethod(form.Get("encryption_method")), KeyTransport: normalizeKeyTransport(form.Get("key_transport")),
		EncryptNameID: form.Get("encrypt_nameid") == "on", EncryptAttributes: form.Get("encrypt_attributes") == "on",
	}
	errMsg := ""
	if md := strings.TrimSpace(form.Get("metadata")); md != "" {
		parsed, err := saml.ParseSPMetadata([]byte(md))
		if err != nil {
			errMsg = err.Error()
		} else {
			sp.EntityID, sp.ACSURLs = parsed.EntityID, parsed.ACSURLs
			if parsed.Certificate != "" {
				sp.Certificate = parsed.Certificate
			}
			if parsed.NameIDFormat != "" {
				sp.NameIDFormat = normalizeNameIDFormat(parsed.NameIDFormat)
			}
			if parsed.SignsRequest {
				sp.RequireSignedRequests = true
			}
			if parsed.SLOURL != "" {
				sp.SLOURL, sp.SLOBinding = parsed.SLOURL, normalizeBinding(parsed.SLOBinding)
			}
			if parsed.SLOSOAPURL != "" {
				sp.SLOSOAPURL = parsed.SLOSOAPURL
			}
			if parsed.EncryptionCert != "" && parsed.EncryptionCert != parsed.Certificate {
				sp.EncryptionCertificate = parsed.EncryptionCert
			}
		}
	}
	oldEntity := ""
	if key != "" {
		old, err := s.spFromKey(key)
		if err != nil {
			s.renderError(w, r, 404, "Not found", "No such service provider.")
			return
		}
		oldEntity = old.EntityID
	}
	if errMsg == "" && len(sp.ACSURLs) == 0 {
		errMsg = "At least one Assertion Consumer Service URL is required."
	}
	if errMsg == "" && sp.Certificate != "" {
		if _, err := saml.ParseCertificate(sp.Certificate); err != nil {
			errMsg = "Certificate: " + err.Error()
		}
	}
	if errMsg == "" && sp.EncryptionCertificate != "" {
		if _, err := saml.ParseCertificate(sp.EncryptionCertificate); err != nil {
			errMsg = "Encryption certificate: " + err.Error()
		}
	}
	if errMsg == "" {
		if _, err := spEncryption(sp); err != nil {
			errMsg = err.Error()
		}
	}
	if errMsg == "" && sp.SLOURL != "" {
		if u, err := url.Parse(sp.SLOURL); err != nil || u.Scheme == "" || u.Host == "" {
			errMsg = "Single Logout URL must be an absolute URL."
		}
	}
	if errMsg == "" && !config.ValidSOAPURL(sp.SLOSOAPURL) {
		errMsg = "SOAP logout URL must be an absolute http or https URL."
	}
	if errMsg == "" {
		if err := s.store.PutSP(sp, oldEntity, key == ""); err != nil {
			errMsg = err.Error()
			if errors.Is(err, store.ErrExists) {
				errMsg = "A service provider with that entity ID already exists."
			}
		}
	}
	if errMsg != "" {
		f := s.spFormFor(sp, key == "")
		f.Metadata = form.Get("metadata")
		f.ACS = form.Get("acs_urls")
		p := s.adminPage(r, sess, u, "sps", "Service provider", f)
		p.Error, p.Flash = errMsg, ""
		s.render(w, 400, "admin_sp", p)
		return
	}
	msg := "saved"
	if key == "" {
		msg = "created"
	}
	redirectMsg(w, r, "/admin/sps/"+sp.Key(), msg)
}

func (s *Server) handleAdminSPDelete(w http.ResponseWriter, r *http.Request, sess *Session, u *store.User) {
	sp, err := s.spFromKey(r.PathValue("key"))
	if err == nil {
		err = s.store.DeleteSP(sp.EntityID)
	}
	if err != nil {
		s.storeError(w, r, err, "No such service provider.")
		return
	}
	redirectMsg(w, r, "/admin/sps", "deleted")
}

// ---- sessions ----

type sessionRow struct {
	S    *Session
	User *store.User
	Mine bool
}

func (s *Server) handleAdminSessions(w http.ResponseWriter, r *http.Request, sess *Session, u *store.User) {
	var rows []sessionRow
	s.sessions.each(func(_ string, x *Session) {
		usr, _ := s.store.User(x.UserID)
		rows = append(rows, sessionRow{S: x, User: usr, Mine: x.ID == sess.ID})
	})
	sort.Slice(rows, func(i, j int) bool { return rows[i].S.LastSeen.After(rows[j].S.LastSeen) })
	s.render(w, 200, "admin_sessions", s.adminPage(r, sess, u, "sessions", "Active sessions", rows))
}

func (s *Server) handleAdminSessionRevoke(w http.ResponseWriter, r *http.Request, sess *Session, u *store.User) {
	h := r.PathValue("handle")
	var id string
	s.sessions.each(func(k string, x *Session) {
		if x.Handle == h {
			id = k
		}
	})
	if id == "" {
		s.renderError(w, r, http.StatusNotFound, "Not found", "No such session. It may have ended already.")
		return
	}
	ended, ok := s.sessions.take(id)
	msg := "revoked"
	if bc, _ := s.endSessionNotify(r.Context(), ended); ok && len(bc.Unconfirmed) > 0 {
		msg = "revoked-unconfirmed"
	}
	redirectMsg(w, r, "/admin/sessions", msg)
}
