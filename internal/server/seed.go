package server

import (
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/mortenskou/idpify/internal/config"
	"github.com/mortenskou/idpify/internal/jose"
	"github.com/mortenskou/idpify/internal/saml"
	"github.com/mortenskou/idpify/internal/store"
	"github.com/mortenskou/idpify/internal/totp"
)

// seed applies the config file to the store:
//   - the admin block is authoritative and re-applied on every start;
//   - users, clients and SPs are created only if they don't exist yet, so
//     changes made in the admin UI survive restarts; with seed_mode
//     "overwrite" existing ones are set to the configured values instead.
func (s *Server) seed(st *store.Store) error {
	return s.seedFrom(st, s.cfg)
}

// seedFrom seeds st from cfg's admin block and seeds: the configuration's,
// or a snapshot's (restoreSnapshot).
// errSignedUp refuses to seed over an account its user made through
// self sign-up: taking it over would give the seed's rights (an admin
// flag, a known password) to an account whose passkeys, second factor and
// sessions belong to whoever signed up.
func errSignedUp(u *store.User) error {
	return fmt.Errorf("the configuration names %q, an account made through self sign-up; delete that account or choose another username", u.Username)
}

func (s *Server) seedFrom(st *store.Store, cfg *config.Config) error {
	if err := checkSeedIDs(st, cfg); err != nil {
		return err
	}
	a := cfg.Admin
	existing, err := st.UserByUsername(a.Username)
	switch {
	case errors.Is(err, store.ErrNotFound):
		hash := a.PasswordHash
		if hash == "" {
			if hash, err = s.hashPassword(a.Password); err != nil {
				return err
			}
		}
		if _, err := st.CreateUser(&store.User{
			ID: a.ID, Username: a.Username, Email: a.Email, Name: a.Name, PasswordHash: hash,
			Admin: true, Managed: true, MFA: normalizeUserMFA(a.MFA),
		}); err != nil {
			return err
		}
		s.log.Info("created admin from config", "username", a.Username)
	case err != nil:
		return err
	case existing.SignedUp:
		return errSignedUp(existing)
	default:
		updated, err := st.UpdateUser(existing.ID, func(u *store.User) error {
			u.Admin, u.Managed, u.Disabled = true, true, false
			u.MFA = normalizeUserMFA(a.MFA)
			if a.Email != "" {
				u.Email = a.Email
			}
			if a.Name != "" {
				u.Name = a.Name
			}
			if a.PasswordHash != "" {
				u.PasswordHash = a.PasswordHash
			} else if !store.CheckPassword(u.PasswordHash, a.Password) {
				h, err := s.hashPassword(a.Password)
				if err != nil {
					return err
				}
				u.PasswordHash = h
			}
			return nil
		})
		if err != nil {
			return err
		}
		s.notePasswordChange(existing, updated)
	}

	overwrite := cfg.SeedMode == config.SeedOverwrite
	for _, us := range cfg.Users {
		if err := s.seedUser(st, us, overwrite); err != nil {
			return fmt.Errorf("user %s: %w", us.Username, err)
		}
	}
	for _, cs := range cfg.Clients {
		if err := s.seedClient(st, cs, overwrite); err != nil {
			return fmt.Errorf("client %s: %w", cs.ClientID, err)
		}
	}
	for _, ss := range cfg.ServiceProviders {
		if err := s.seedSP(st, ss, overwrite); err != nil {
			return err
		}
	}
	for _, ps := range cfg.Provisioning {
		if err := seedTarget(st, ps, overwrite); err != nil {
			return fmt.Errorf("provisioning target %s: %w", ps.ID, err)
		}
	}
	return nil
}

// seedTarget creates the provisioning target when missing, and in
// overwrite mode replaces an existing one. Its records (what was
// provisioned to it) are kept either way, and nothing is sent.
func seedTarget(st *store.Store, ps config.ProvisioningSeed, overwrite bool) error {
	_, err := st.Target(ps.ID)
	exists := err == nil
	if exists && !overwrite {
		return nil
	}
	return st.PutTarget(&store.ProvisioningTarget{ID: ps.ID, Name: ps.Name, Disabled: !ps.IsEnabled(), BaseURL: ps.BaseURL,
		Token: ps.Token, ScopeGroups: ps.ScopeGroups, ProvisionGroups: ps.ProvisionGroups, Deprovision: ps.Deprovision,
		PatchStyle: ps.PatchStyle, ExternalID: ps.ExternalID, Fault: ps.Fault, CycleInterval: ps.CycleInterval}, !exists)
}

// seedUser creates the user when no user has its username. In overwrite
// mode an existing user is set to exactly the configured values; its ID,
// passkeys, creation time and last sign-in are kept, and so are an
// unchanged password hash (hashing is slow on purpose) and the last TOTP
// step for an unchanged secret (so a used code cannot be replayed).
func (s *Server) seedUser(st *store.Store, us config.UserSeed, overwrite bool) error {
	if us.TOTPSecret != "" {
		if _, err := totp.DecodeSecret(us.TOTPSecret); err != nil {
			return err
		}
	}
	existing, err := st.UserByUsername(us.Username)
	switch {
	case errors.Is(err, store.ErrNotFound):
		u := &store.User{ID: us.ID, Username: us.Username}
		if err := applyUserSeed(u, us, s.now(), s.hashPassword); err != nil {
			return err
		}
		_, err = st.CreateUser(u)
		return err
	case err != nil:
		return err
	case !overwrite:
		return nil
	case existing.SignedUp:
		return errSignedUp(existing)
	}
	updated, err := st.UpdateUser(existing.ID, func(u *store.User) error {
		u.Username = us.Username
		return applyUserSeed(u, us, s.now(), s.hashPassword)
	})
	if err != nil {
		return err
	}
	s.notePasswordChange(existing, updated)
	return nil
}

// applySeedChanges does, after the sessions file is loaded, what the admin
// form does for the same change to a user, for the changes this start's
// seeding made: a password set by the configuration is an administrator
// setting it (revokeOnPasswordChange, and the user's sessions end). Disabled and missing users are
// handled by loadSessions. Nothing is sent: no back-channel or SOAP logout
// (the apps may not be running yet) and no provisioning.
func (s *Server) applySeedChanges() {
	for _, id := range s.seedPasswordChanged {
		s.revokeOnPasswordChange(id, false)
		// The user's sessions end, as after an administrator's change,
		// without telling anyone.
		var ids []string
		s.sessions.each(func(k string, x *Session) {
			if x.UserID == id {
				ids = append(ids, k)
			}
		})
		for _, k := range ids {
			s.sessions.del(k)
		}
	}
	s.seedPasswordChanged = nil
}

// notePasswordChange records an existing user whose password the
// configuration changed (or removed), so that the start revokes what an
// administrator setting the password would (applySeedChanges).
func (s *Server) notePasswordChange(before, after *store.User) {
	if after != nil && before.PasswordHash != after.PasswordHash {
		s.seedPasswordChanged = append(s.seedPasswordChanged, after.ID)
	}
}

// applyUserSeed sets every field of u that the configuration describes;
// now is when seeded consents are granted.
func applyUserSeed(u *store.User, us config.UserSeed, now time.Time, hash func(string) (string, error)) error {
	u.Email, u.Name, u.Groups, u.Claims = us.Email, us.Name, us.Groups, us.Claims
	u.Admin, u.Disabled, u.MFA, u.Managed = us.Admin, us.Disabled, normalizeUserMFA(us.MFA), false
	switch {
	case us.PasswordHash != "":
		u.PasswordHash = us.PasswordHash
	case us.Password == "":
		u.PasswordHash = ""
	case u.PasswordHash == "" || !store.CheckPassword(u.PasswordHash, us.Password):
		h, err := hash(us.Password)
		if err != nil {
			return err
		}
		u.PasswordHash = h
	}
	switch {
	case us.CIBAUserCodeHash != "":
		u.CIBAUserCodeHash = us.CIBAUserCodeHash
	case us.CIBAUserCode == "":
		u.CIBAUserCodeHash = ""
	case u.CIBAUserCodeHash == "" || !store.CheckPassword(u.CIBAUserCodeHash, us.CIBAUserCode):
		h, err := hash(us.CIBAUserCode)
		if err != nil {
			return err
		}
		u.CIBAUserCodeHash = h
	}
	if u.TOTPSecret != us.TOTPSecret || !u.TOTPEnabled {
		u.TOTPLastStep, u.TOTPEnrolledAt = 0, time.Time{}
		if us.TOTPSecret != "" {
			u.TOTPEnrolledAt = time.Now().UTC()
		}
	}
	u.TOTPSecret, u.TOTPEnabled = us.TOTPSecret, us.TOTPSecret != ""
	if us.Passkeys != nil {
		u.Passkeys = passkeysFromSeed(us.Passkeys)
	}
	if us.Consents != nil {
		u.Consents = map[string]store.Consent{}
		for id, scopes := range us.Consents {
			u.Consents[id] = store.Consent{Scopes: slices.Clone(scopes), GrantedAt: now.UTC()}
		}
	}
	if !us.CreatedAt.IsZero() {
		u.CreatedAt = us.CreatedAt.UTC()
	}
	return nil
}

// passkeysFromSeed turns passkey seeds into stored passkeys.
func passkeysFromSeed(ps []config.PasskeySeed) []store.Passkey {
	out := make([]store.Passkey, 0, len(ps))
	for _, p := range ps {
		out = append(out, store.Passkey{ID: p.ID, Name: p.Name, PublicKey: slices.Clone(p.PublicKey), Alg: p.Alg,
			SignCount: p.SignCount, AAGUID: p.AAGUID, UserVerified: p.UserVerified, Backup: p.Backup, CreatedAt: p.CreatedAt})
	}
	return out
}

// seedClient creates the client when missing, and in overwrite mode
// replaces an existing one (the store keeps its creation time).
func (s *Server) seedClient(st *store.Store, cs config.ClientSeed, overwrite bool) error {
	_, err := st.Client(cs.ClientID)
	exists := err == nil
	if exists && !overwrite {
		return nil
	}
	c := &store.Client{ID: cs.ClientID, Secret: cs.ClientSecret, Name: cs.Name, RedirectURIs: cs.RedirectURIs,
		PostLogoutRedirectURIs: cs.PostLogoutRedirectURIs, Public: cs.Public, MFA: normalizePolicy(cs.MFA), Fault: cs.Fault, Consent: cs.Consent, RequiredScopes: cs.RequiredScopes,
		BackchannelLogoutURI: cs.BackchannelLogoutURI, BackchannelLogoutSessionRequired: cs.BackchannelLogoutSessionRequired,
		FrontchannelLogoutURI: cs.FrontchannelLogoutURI, FrontchannelLogoutSessionRequired: cs.FrontchannelLogoutSessionRequired,
		APIScopes: cs.APIScopes, TokenExchange: cs.TokenExchange,
		ImplicitIDToken: cs.ImplicitIDToken, ImplicitAccessToken: cs.ImplicitAccessToken,
		AuthMethod: cs.TokenEndpointAuthMethod, RequireSignedRequestObject: cs.RequireSignedRequestObject,
		RequirePushedAuthorizationRequests: cs.RequirePushedAuthorizationRequests, FAPI: cs.FAPI,
		DPoPBoundAccessTokens: cs.DPoPBoundAccessTokens, DPoPNonce: cs.DPoPNonce,
		IDTokenAlg: normalizeAlg(cs.IDTokenAlg), AccessTokenAlg: normalizeAlg(cs.AccessTokenAlg), AuthorizationAlg: normalizeAlg(cs.AuthorizationAlg),
		UserinfoAlg: cs.UserinfoAlg, IDTokenEncAlg: cs.IDTokenEncAlg, IDTokenEncEnc: cs.IDTokenEncEnc,
		AllowedOrigins: cs.AllowedOrigins, AllowAnyOrigin: cs.AllowAnyOrigin, EmptyGroups: cs.EmptyGroups, ClaimsParameter: normalizeClaimsParameter(cs.ClaimsParameter),
		BackchannelTokenDeliveryMode:          normalizeDeliveryMode(cs.BackchannelTokenDeliveryMode),
		BackchannelUserCodeParameter:          cs.BackchannelUserCodeParameter,
		BackchannelAuthRequestSigningAlg:      cs.BackchannelAuthRequestSigningAlg,
		BackchannelClientNotificationEndpoint: cs.BackchannelClientNotificationEndpoint}
	c.JWKSURI = cs.JWKSURI
	c.RequestURIs = slices.Clone(cs.RequestURIs)
	c.CertBoundTokens = cs.TLSClientCertificateBoundAccessTokens
	for kind, v := range cs.MTLS().Subjects {
		c.TLSSubject = &store.TLSSubject{Kind: kind, Value: v}
	}
	if len(cs.JWKS) > 0 {
		ks, err := jose.ParseClientKeys(cs.JWKS)
		if err != nil {
			return fmt.Errorf("jwks: %w", err)
		}
		c.JWKS = ks.JSON()
	}
	if c.Public {
		c.Secret = ""
	}
	return st.PutClient(c, !exists)
}

// seedSP creates the service provider when missing, and in overwrite mode
// replaces an existing one (the store keeps its creation time).
func (s *Server) seedSP(st *store.Store, ss config.SPSeed, overwrite bool) error {
	_, err := st.SP(ss.EntityID)
	exists := err == nil
	if exists && !overwrite {
		return nil
	}
	if ss.Certificate != "" {
		if _, err := saml.ParseCertificate(ss.Certificate); err != nil {
			return fmt.Errorf("sp %s certificate: %w", ss.EntityID, err)
		}
	}
	sp := &store.ServiceProvider{EntityID: ss.EntityID, Name: ss.Name, ACSURLs: ss.ACSURLs,
		NameIDFormat: normalizeNameIDFormat(ss.NameIDFormat), MFA: normalizePolicy(ss.MFA), SignResponse: ss.SignResponse,
		Certificate: ss.Certificate, RequireSignedRequests: ss.RequireSignedRequests, Fault: ss.Fault,
		SLOURL: ss.SLOURL, SLOBinding: normalizeBinding(ss.SLOBinding), SLOSOAPURL: ss.SLOSOAPURL, EncryptAssertions: ss.EncryptAssertions,
		EncryptionCertificate: ss.EncryptionCertificate, EncryptionMethod: normalizeEncMethod(ss.EncryptionMethod),
		KeyTransport: normalizeKeyTransport(ss.KeyTransport), EncryptNameID: ss.EncryptNameID, EncryptAttributes: ss.EncryptAttributes}
	if sp.EncryptAssertions || sp.EncryptNameID || sp.EncryptAttributes {
		if _, err := spEncryption(sp); err != nil {
			return fmt.Errorf("sp %s: %w", ss.EntityID, err)
		}
	}
	if err := st.PutSP(sp, ss.EntityID, !exists); err != nil {
		return fmt.Errorf("sp %s: %w", ss.EntityID, err)
	}
	return nil
}

// checkSeedIDs refuses fixed user IDs that conflict with the store, before
// anything is written: a configured ID must be the stored ID of the user
// with that username, or belong to no stored user. Renaming would orphan
// the sessions and passkeys bound to the old ID, so it is never done.
func checkSeedIDs(st *store.Store, cfg *config.Config) error {
	type seed struct{ entry, username, id string }
	seeds := []seed{{"admin", cfg.Admin.Username, cfg.Admin.ID}}
	for _, u := range cfg.Users {
		seeds = append(seeds, seed{fmt.Sprintf("user %q", u.Username), u.Username, u.ID})
	}
	for _, sd := range seeds {
		if sd.id == "" {
			continue
		}
		if u, err := st.UserByUsername(sd.username); err == nil {
			if u.ID != sd.id {
				return fmt.Errorf("%s: configured id %q differs from the stored id %q; remove the id or start with an empty store", sd.entry, sd.id, u.ID)
			}
			continue
		} else if !errors.Is(err, store.ErrNotFound) {
			return err
		}
		if u, err := st.User(sd.id); err == nil {
			return fmt.Errorf("%s: id %q already belongs to stored user %q", sd.entry, sd.id, u.Username)
		}
	}
	return nil
}

func normalizePolicy(p string) string {
	switch p {
	case store.MFARequired, store.MFANone:
		return p
	}
	return store.MFAOptional
}

func normalizeUserMFA(p string) string {
	if p == store.MFARequired {
		return p
	}
	return ""
}

func normalizeNameIDFormat(f string) string {
	switch f {
	case "email", "":
		return saml.NameIDEmail
	case "persistent":
		return saml.NameIDPersistent
	case "transient":
		return saml.NameIDTransient
	case "unspecified":
		return saml.NameIDUnspecified
	}
	return f
}

func normalizeBinding(b string) string {
	if strings.EqualFold(b, "post") || strings.EqualFold(b, saml.BindingPOST) {
		return "post"
	}
	return "redirect"
}

func normalizeEncMethod(m string) string {
	switch m {
	case "aes128-gcm":
		return saml.EncAES128GCM
	case "aes256-cbc":
		return saml.EncAES256CBC
	case "aes128-cbc":
		return saml.EncAES128CBC
	case saml.EncAES128GCM, saml.EncAES256CBC, saml.EncAES128CBC, saml.EncAES256GCM:
		return m
	}
	return saml.EncAES256GCM
}

func normalizeKeyTransport(k string) string {
	if k == "rsa-oaep" || k == saml.KeyRSAOAEP11 {
		return saml.KeyRSAOAEP11
	}
	return saml.KeyRSAOAEPMGF1P
}

// spEncryption returns the encryption settings for an SP, or nil when
// nothing is encrypted for it (assertions, NameID or attributes).
func spEncryption(sp *store.ServiceProvider) (*saml.Encryption, error) {
	var what string
	switch {
	case sp.EncryptAssertions:
		what = "assertion encryption"
	case sp.EncryptNameID:
		what = "NameID encryption"
	case sp.EncryptAttributes:
		what = "attribute encryption"
	default:
		return nil, nil
	}
	pemStr := sp.EncryptionCertificate
	if strings.TrimSpace(pemStr) == "" {
		pemStr = sp.Certificate
	}
	cert, err := saml.ParseCertificate(pemStr)
	if err != nil {
		return nil, fmt.Errorf("encryption certificate: %w", err)
	}
	if cert == nil {
		return nil, errors.New(what + " is on but no encryption certificate is configured. Add the service provider's encryption or signing certificate, or turn it off.")
	}
	return &saml.Encryption{Cert: cert, Method: normalizeEncMethod(sp.EncryptionMethod), KeyTransport: normalizeKeyTransport(sp.KeyTransport)}, nil
}
