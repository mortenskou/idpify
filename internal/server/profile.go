package server

import (
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/mortenskou/idpify/internal/config"
	"github.com/mortenskou/idpify/internal/saml"
	"github.com/mortenskou/idpify/internal/store"
)

// An emulation profile presents the protocol surface of a hosted identity
// provider: its issuer, endpoint paths, discovery, claims and SAML
// attribute names. A server runs exactly one profile (s.prof, never nil).
// Every hook is optional; a nil hook is the "nothing" default, so the none
// profile is the zero value and a hook added for one provider leaves the
// others unchanged.
type profile struct {
	name  string // the emulate.profile value
	label string // the provider's name on the admin overview
	// loopback is how a loopback redirect URI's port may differ at the
	// provider's authorization paths (loopbackFor); the zero value is
	// RFC 8252's rule. loopbackAtAuthorize applies it at /authorize too,
	// for a provider whose authorization path that is.
	loopback            loopbackRule
	loopbackAtAuthorize bool
	// issuer returns the OIDC issuer; nil or "" means cfg.Issuer.
	issuer func(cfg *config.Config) string
	// logoutToRedirectURIs makes sign-out also accept a client's
	// registered redirect URIs as the post_logout_redirect_uri (AD FS
	// checks the client's RedirectUris); exact match only.
	logoutToRedirectURIs bool
	// opaquePrefix makes opaque access tokens GitHub-style: the prefix
	// and 36 letters and digits (GitHub's gho_).
	opaquePrefix string
	// accessTTL gives an access token for scope its lifetime when not 0
	// (GitHub's tokens that do not expire).
	accessTTL func(s *Server, scope string) time.Duration
	// accessIssuer is the access tokens' iss when it is not the OIDC
	// issuer (AD FS's access_token_issuer); nil keeps the OIDC issuer.
	accessIssuer func(s *Server) string
	// routes are the profile's endpoints: literal ServeMux patterns,
	// registered after the root routes. They must not use a wildcard,
	// lie under IdPify's own paths or repeat a root route
	// (TestProfileRoutesLiteral). A provider endpoint at a root path with
	// other parameters is a hook in the root handler, not a route here.
	routes func(s *Server) []route
	// claims adds the profile's claims to a token or userinfo answer. It
	// runs after the standard and custom claims, so a custom claim cannot
	// override a profile claim, and it must not set iss, exp, iat, nbf,
	// nonce, at_hash, c_hash or sid (they carry the client faults) or aud
	// (TestProfileClaimsKeepFaultClaims).
	claims func(s *Server, c claimCtx, m map[string]any)
	// fault applies the profile's own client faults (c.client.Fault) to an
	// ID token, a JWT access token or a userinfo answer, after the claims
	// hook and beside the built-in faults; unlike claims it may change iss
	// and aud. nil applies none.
	fault func(s *Server, c claimCtx, m map[string]any)
	// samlIssuer is the IdP's SAML entity ID under the profile (nil keeps
	// the configured issuer); read once into s.samlIssuer.
	samlIssuer func(s *Server) string
	// samlAttrs are attributes the profile adds to SAML assertions, after
	// IdPify's own.
	samlAttrs func(s *Server, u *store.User) []saml.Attribute
	// externalID is the user's SCIM externalId in provisioning (scim.go);
	// nil means the user ID.
	externalID func(s *Server, u *store.User) string
	// overview are rows the profile adds to the OpenID Connect card of the
	// admin overview (the Instance card names the profile on its own).
	overview func(s *Server) []option
	// subject is the OIDC sub for a user ID; nil means the user ID. A
	// profile that sets it sets userBySubject too.
	subject func(s *Server, userID string) string
	// userBySubject finds the user a sub names, for endpoints that read a
	// user from a token; nil means store.User. It must refuse a sub that
	// names no user.
	userBySubject func(s *Server, sub string) (*store.User, error)
	// tokenUser finds the user an access token was issued for, for
	// userinfo and token exchange; nil means userBySubject of its sub. A
	// profile whose access-token sub is not its subject sets it. It must
	// refuse a token that names no user.
	tokenUser func(s *Server, claims map[string]any) (*store.User, error)
	// introspect adds the profile's members to the introspection answer
	// for an active access token (its verified claims); nil adds none.
	introspect func(s *Server, out map[string]any)
	// audience decides a token's aud: def is IdPify's (the client, or the
	// API an access token is for); u is the token's user (nil for an
	// app-only token); ok false leaves aud out. nil keeps def. The
	// wrong_audience fault then replaces an aud that is there.
	audience func(s *Server, kind claimKind, c *store.Client, u *store.User, api *apiTarget, def string) (aud string, ok bool)
	// apiScope replaces resolveScope for a profile whose requests name the
	// API with an audience parameter (apiFor): it returns the API (nil for
	// none), the scope the tokens carry and an error that refuses the
	// request. nil means resolveScope, with the scope unchanged.
	apiScope func(s *Server, r apiRequest) (*apiTarget, string, *oauthError)
	// accessToken shapes an access token after its API is known: aud, when
	// not nil, replaces the token's aud (wrong_audience still replaces it
	// all), and opaque makes the token an opaque string that only userinfo,
	// introspection and revocation accept. nil keeps the JWT and its aud.
	accessToken func(s *Server, c *store.Client, u *store.User, api *apiTarget, scope string) (aud any, opaque bool)
	// accessTokenTyp is the typ header of a JWT access token for api (nil
	// when it has none); nil means at+jwt. A profile that sets it must
	// keep ID tokens without jti: verifyAccessToken tells a typ JWT access
	// token from an ID token by its jti.
	accessTokenTyp func(s *Server, api *apiTarget) string
	// userinfoShape gives, for a userinfo request's path, a function that
	// turns the claims into the provider's answer there (Google's v2
	// fields), or nil for the claims as they are.
	userinfoShape func(path string) func(map[string]any) map[string]any
	// opaqueAccess makes every access token opaque, whatever accessToken
	// says: its record (s.opaque) also holds aud, auth_time, amr and the
	// grant, so userinfo, introspection, token exchange and tokeninfo
	// accept it, JWT access tokens are refused, and with sessions.persist
	// the records are saved with the sessions.
	opaqueAccess bool
	// userinfoAudience refuses, at userinfo, a JWT access token whose aud
	// is not the profile's userinfo audience (Auth0's {issuer}userinfo, AD
	// FS's urn:microsoft:userinfo); nil accepts any.
	userinfoAudience func(s *Server, aud any) error
	// resource makes the provider's paths read the resource parameter
	// (AD FS): at authorization and the grants that take a scope, as at
	// IdPify's own paths, and at refresh it names the API the new access
	// token is for (multi-resource refresh tokens). A plain client ID
	// names an API there too.
	resource bool
	// organization reads an authorization request's organization
	// parameter: the organization's ID, or why the request is refused. nil
	// ignores the parameter.
	organization func(s *Server, value string) (id, refusal string)
	// orgMember reports whether the user may sign in through the
	// organization with this ID; checked after sign-in, before consent.
	orgMember func(s *Server, orgID string, u *store.User) bool
	// authorize reads the provider's own parameters of an authorization
	// request, after IdPify's checks in validateAuthorization (so pushed
	// requests too): it may change the Pending (the login hint, what the
	// code records) or refuse the request with an error code and
	// description for the redirect URI. nil reads none.
	authorize func(s *Server, q url.Values, p *Pending) (code, desc string)
	// extraScopes may stand next to an API's scopes, as the OIDC scopes
	// may; nil means none.
	extraScopes []string
	// refreshToken is the string a new refresh token is handed out as,
	// given the grant, its user, its random value (nil keeps the random
	// value). The grant is stored under the returned string.
	refreshToken func(s *Server, g *refreshGrant, u *store.User, random string, ttl time.Duration) string
	// tokenResponse adds members to a token response; sid is the session's
	// ID ("" for none) and refreshTTL the refresh token lifetime.
	tokenResponse func(s *Server, resp map[string]any, sid string, refreshTTL time.Duration)
	// authzParams adds parameters to a successful authorization response;
	// sid is the session's ID.
	authzParams func(s *Server, params map[string]string, sid string)
	// sessionEnded runs when a session is ended on purpose (notifyLogout,
	// which every such path calls), before the apps are told; nil does
	// nothing. It must not be called with issuing held.
	sessionEnded func(s *Server, sess *Session)
	// defaultScopes are granted with every request, as a provider's default
	// client scopes are (Keycloak's profile and email): withDefaultScopes
	// adds them where a request's scope is first read, and consent shows
	// them without a checkbox.
	defaultScopes []string
	// fullAPIScopes keeps the requested scope string in an API's access
	// token, OIDC scopes and the API's own prefix included, rather than
	// the API's bare scope names.
	fullAPIScopes bool
	// reenableKeepsRefresh keeps a disabled user's refresh tokens: they are
	// refused while the user is disabled and work again once the user is
	// enabled, as the provider keeps them until an administrator revokes
	// them. false (the default) ends them for good at the disable. A
	// deleted user's refresh tokens end under every profile.
	reenableKeepsRefresh bool
	// keepRefresh makes refresh tokens reusable: the refresh grant leaves
	// the refresh token valid and returns no new one.
	keepRefresh bool
	// refreshExpiry gives every refresh token its own expiry
	// (refreshGrant.Expires, refresh_token_ttl from its issue), read with
	// the server's clock, and keeps it refreshKept longer, so a refresh can
	// say it expired (AADSTS700082).
	refreshExpiry bool
	// spaRefresh is the fixed lifetime of the refresh tokens from a code
	// redeemed with an Origin header (Entra's single-page apps), counted
	// from the redemption, or refresh_token_ttl when that is shorter; every
	// refresh token from it keeps that expiry (refreshGrant.SPAExpires),
	// AADSTS700084 after. 0 for none.
	spaRefresh time.Duration
	// passwordRevokes revokes public clients' refresh tokens when a
	// password changes (revokeOnPasswordChange): the user's own change
	// those from sign-ins with a password, an administrator's all of them.
	// A revoked one is kept until it expires, so a refresh can say why
	// (AADSTS50173).
	passwordRevokes bool
	// reuseRefresh leaves a used refresh token valid too, but the refresh
	// grant still returns a new one (Entra's rule).
	reuseRefresh bool
	// refreshPolicy decides whether a grant's response carries a refresh
	// token (when it may: with a user, at the token endpoint): decided
	// false leaves it to IdPify's rule (offline_access, or
	// refreshWithoutOffline). nil decides nothing.
	refreshPolicy func(s *Server, c *store.Client, o tokenOpts) (issue, decided bool)
	// refreshWithoutOffline gives a refresh token wherever a grant may
	// carry one (with a user), whether or not offline_access is in the
	// granted scope.
	refreshWithoutOffline bool
	// refreshScope replaces the refresh grant's narrowing rule (the
	// request's scope may only leave scopes out): from the grant and the
	// request's scope ("" when it sends none) it returns the scope the
	// tokens carry, or the refusal and its AADSTS code. The new refresh
	// token keeps the grant's scope. nil narrows.
	refreshScope func(s *Server, c *store.Client, u *store.User, g *refreshGrant, req string) (string, int, *oauthError)
	// tokenError writes a refused token request with an AADSTS code in the
	// provider's shape at this request's path: handled false leaves it to
	// IdPify's body. nil handles none.
	tokenError func(s *Server, w http.ResponseWriter, r *http.Request, e oauthError, code int) (handled bool)
	// refusals words token endpoint refusals the provider's way at its
	// paths (s.refuse): each kind's status, error and description. A kind
	// not in the map keeps IdPify's answer.
	refusals map[refusal]oauthError
	// userinfoError writes a userinfo refusal of a bearer token at the
	// provider's paths: status, the error code ("" for a request without a
	// token) and IdPify's description. handled false keeps IdPify's.
	userinfoError func(s *Server, w http.ResponseWriter, status int, code, desc string) (handled bool)
	// userinfoNeedsOpenID refuses, at the provider's paths, a token whose
	// scope lacks openid (through userinfoError, 403 insufficient_scope).
	userinfoNeedsOpenID bool
	// publicRevoke makes /revoke without any client credentials revoke a
	// remembered access or refresh token's whole grant, with the token in
	// the query or the form, and answer 400 invalid_token for any other
	// token (googleRevoke); with credentials it stays RFC 7009's.
	publicRevoke bool
	// revokeRefreshOnly is a revocation path (a profile route to
	// handleRevoke) that answers unsupported_token_type for a token this
	// server signed; "" for none. The root /revoke never does.
	revokeRefreshOnly string
	// logoutParams reads the provider's own parameters of /logout when
	// post_logout_redirect_uri is absent. handled false leaves the request
	// to IdPify's logout; otherwise final is where the logout ends (after
	// SAML and back- and front-channel logout), or refusal says why the
	// browser is not sent back (the session still ends). nil handles none.
	logoutParams func(s *Server, form url.Values) (final string, handled bool, refusal string)
	// discovery changes endpoint URLs of the root discovery document (the
	// provider's own paths); it must not change issuer
	// (TestProfileDiscoveryKeepsIssuer). nil changes nothing.
	discovery func(s *Server, doc map[string]any)
	// jsonPaths are profile paths of the token, revocation and device
	// authorization endpoints that also read a JSON object as their
	// parameters (parseTokenForm); root paths never do.
	jsonPaths []string
	// device is how the provider answers the device flow at its paths
	// (devicestyle.go); nil keeps IdPify's answers.
	device *deviceStyle
	// responseModes are response modes the authorization endpoint accepts
	// besides query, fragment and form_post, listed in discovery too. The
	// only one is webMessage (Auth0); nil adds none.
	responseModes []string
	// crossSiteSession makes the session cookie SameSite=None with an
	// https issuer, as the provider's own session cookie is, so a hidden
	// frame on another site gets the session (silent authentication).
	// Over http it stays Lax: SameSite=None needs Secure.
	crossSiteSession bool
	// faults are client faults only this profile has, as offered on the
	// client page; config.ProfileFaults lists the same values for loading.
	// They have no effect under another profile.
	faults []option

	// The provider surface: the profile's routes and the root paths in
	// providerRoot offer only what the provider offers (onProviderSurface).
	// IdPify's other root paths keep every feature, on purpose.

	// providerRoot are the root paths the profile presents as its
	// provider's own (Google's /token, say); nil means none.
	providerRoot func(s *Server) []string
	// grants are the token endpoint's grant types the provider has; at
	// the provider surface any other grant is refused before anything is
	// used up, and discovery lists no other. nil allows every grant.
	grants []string
	// unsupportedGrant writes the provider's refusal of a grant it lacks;
	// nil writes RFC 6749's unsupported_grant_type.
	unsupportedGrant func(s *Server, w http.ResponseWriter, grant string)
	// grantCheck refuses, at the provider surface, IdPify's form of a
	// grant the provider has in another form (the token request's
	// parameters); nil refuses none.
	grantCheck func(s *Server, f url.Values) *oauthError
	// hiddenGrants are grant types the provider's discovery leaves out
	// even where IdPify offers them.
	hiddenGrants []string
	// noDiscovery are members the provider's discovery documents leave
	// out. The members of a grant it lacks (CIBA's, the device
	// authorization endpoint) go with the grant.
	noDiscovery []string
	// noDPoP: the provider has no DPoP. At the provider surface a proof
	// is ignored (tokens stay Bearer) and discovery does not list it.
	// clientSecretJWT: at the provider's paths a client authenticates
	// with a client_secret that is a JWT it signs (Apple's,
	// appleClientSecret), not a shared secret.
	// authzRules replaces IdPify's response type rules (and its client
	// permission and nonce rules for id_token) at the provider's
	// authorization path: a refusal's error code and description, or "".
	authzRules func(q url.Values, rt responseType, rtOK bool) (code, desc string)
	// cancelParams are the parameters a cancelled sign-in answers at the
	// provider's paths (nil keeps access_denied with IdPify's description).
	cancelParams func(s *Server) map[string]string
	// firstAuthorization runs before a provider request's answer: it may
	// answer itself (done), or return the request to answer.
	firstAuthorization func(s *Server, w http.ResponseWriter, r *http.Request, p *Pending, sess *Session) (*Pending, bool)
	// authzResponse adds members to a provider request's successful
	// authorization response.
	authzResponse func(s *Server, p *Pending, sess *Session, params map[string]string)
	// policy is the policy (B2C's user flow) a request at the provider's
	// paths names, from its path or a parameter; ok false when it names
	// none or an unknown one. nil: requests name no policy.
	policy func(s *Server, r *http.Request) (name string, ok bool)
	// apiScopePrefix is a prefix a provider puts before API scopes (B2C's
	// https://{tenant}.onmicrosoft.com/), removed before the API is found.
	apiScopePrefix  func(s *Server) string
	clientSecretJWT bool
	// errorForm gives the status and body of an error answer at the
	// provider's token and revocation paths (providerErrors), from the
	// status, error code and description written; a nil body is
	// {"error": code} only.
	errorForm func(s *Server, status int, code, desc string) (int, any)
	noDPoP    bool
	// mtls: the provider offers mutual TLS client authentication and
	// certificate-bound tokens at its paths (RFC 8705). Without it the
	// provider surface refuses them and discovery does not list them.
	mtls bool
	// rateLimitHeaders is the prefix of the provider's rate limit headers
	// (Limit, Remaining, Reset), sent on every answer under a rate limit;
	// "" sends none (ratelimit.go).
	rateLimitHeaders string
	// rateLimitBody writes the provider's 429 body; nil is IdPify's.
	rateLimitBody func(w http.ResponseWriter, desc string)
	// Lockout answers (lockout.go): hideLockout answers a locked account
	// as a wrong password; lockedPage is the sign-in page's text ("" for
	// IdPify's); lockedGrant answers the password grant, reporting whether
	// it did.
	hideLockout bool
	// accountPicker is the account picker page's title; non-empty keeps
	// several accounts per browser and shows the picker (accounts.go).
	accountPicker string
	// signOutPicker asks which account to sign out of when a sign-out
	// names none of several; signedOutTiles keeps signed-out accounts on
	// the picker (Entra, accounts.go).
	signOutPicker, signedOutTiles bool
	lockedPage                    string
	lockedGrant                   func(s *Server, w http.ResponseWriter, r *http.Request) bool
}

// claimKind is what a claims hook is adding to.
type claimKind int

const (
	claimsIDToken claimKind = iota
	claimsAccessToken
	claimsUserinfo
)

// claimCtx tells a claims hook whom the claims are for.
type claimCtx struct {
	kind claimKind
	user *store.User // nil for an app-only access token
	// client is the requesting client; for userinfo the access token's
	// client, nil when it no longer exists.
	client *store.Client
	api    *apiTarget // non-nil when the access token is for an API
	scope  string     // the scope the token or answer carries
	// lineage is the sign-in's lineage (tokens only; empty for userinfo).
	lineage lineage
	// grant is the token endpoint's grant_type the token comes from ("" for
	// the authorization endpoint, the test API and userinfo).
	grant string
	// org is the ID of the organization the user signed in through (tokens
	// only; "" for none).
	org string
	// front says the token is returned by the authorization endpoint
	// (implicit and hybrid responses).
	front bool
	// first says the token comes from the user's first authorization of
	// the client (Apple profile).
	first bool
	// policy is the B2C policy of the grant (tokens only).
	policy string
}

// route is one profile endpoint. alias names the root path of the CORS
// table (cors.go) that the route stands for, such as "/token" or "/jwks";
// the route then answers CORS and preflights exactly as that path does,
// with the table's methods. Every route that serves a table endpoint sets
// it (TestProfileRoutesCORSAlias); the others leave it empty and answer no
// CORS.
type route struct {
	pattern string
	h       http.HandlerFunc
	alias   string
}

// profiles are the registered profiles by emulate.profile value.
var profiles = map[string]*profile{
	config.ProfileNone:     {name: config.ProfileNone, label: "None"},
	config.ProfileEntra:    &entraProfile,
	config.ProfileCognito:  &cognitoProfile,
	config.ProfileOkta:     &oktaProfile,
	config.ProfileAuth0:    &auth0Profile,
	config.ProfileGoogle:   &googleProfile,
	config.ProfileFirebase: &firebaseProfile,
	config.ProfileKeycloak: &keycloakProfile,
	config.ProfileApple:    &appleProfile,
	config.ProfileB2C:      &b2cProfile,
	config.ProfileADFS:     &adfsProfile,
	config.ProfileGitHub:   &githubProfile,
}

// profileFor returns the profile the configuration chooses. Loading has
// already refused unknown names; anything else falls back to none.
func profileFor(cfg *config.Config) *profile {
	if cfg.EntraExternalID() {
		return &entraExternalProfile
	}
	if p := profiles[cfg.Profile()]; p != nil {
		return p
	}
	return profiles[config.ProfileNone]
}

// profileIssuer is the OIDC issuer under p.
func profileIssuer(p *profile, cfg *config.Config) string {
	if p.issuer != nil {
		if iss := p.issuer(cfg); iss != "" {
			return iss
		}
	}
	return cfg.Issuer
}

// profileClaims runs the profile's claims hook, if it has one.
func (s *Server) profileClaims(c claimCtx, m map[string]any) {
	if f := s.prof.claims; f != nil {
		f(s, c, m)
	}
}

// profileFault runs the profile's fault hook, if it has one and there is
// a client.
func (s *Server) profileFault(c claimCtx, m map[string]any) {
	if f := s.prof.fault; f != nil && c.client != nil {
		f(s, c, m)
	}
}

// profileSAMLAttrs runs the profile's SAML attribute hook, if it has one.
func (s *Server) profileSAMLAttrs(u *store.User) []saml.Attribute {
	if f := s.prof.samlAttrs; f != nil {
		return f(s, u)
	}
	return nil
}

// profileExternalID is the user's SCIM externalId: the profile's, or the
// user ID.
func (s *Server) profileExternalID(u *store.User) string {
	if f := s.prof.externalID; f != nil {
		return f(s, u)
	}
	return u.ID
}

// profileOverview runs the profile's overview hook, if it has one.
func (s *Server) profileOverview() []option {
	if f := s.prof.overview; f != nil {
		return f(s)
	}
	return nil
}

// profileRoutes are the chosen profile's routes, or none.
func (s *Server) profileRoutes() []route {
	if s.prof.routes == nil {
		return nil
	}
	return s.prof.routes(s)
}

// subjectOf is the sub of the user with this ID under the profile.
func (s *Server) subjectOf(userID string) string {
	if f := s.prof.subject; f != nil {
		return f(s, userID)
	}
	return userID
}

// userBySubject is the user a token's sub names under the profile.
func (s *Server) userBySubject(sub string) (*store.User, error) {
	if f := s.prof.userBySubject; f != nil {
		return f(s, sub)
	}
	return s.store.User(sub)
}

// tokenUser is the user an access token (its verified claims) was issued
// for under the profile.
func (s *Server) tokenUser(claims map[string]any) (*store.User, error) {
	if f := s.prof.tokenUser; f != nil {
		return f(s, claims)
	}
	sub, _ := claims["sub"].(string)
	return s.userBySubject(sub)
}

// profileIntrospect runs the profile's introspection hook, if it has one.
func (s *Server) profileIntrospect(out map[string]any) {
	if f := s.prof.introspect; f != nil {
		f(s, out)
	}
}

// accessIssuer is the iss of this server's access tokens.
func (s *Server) accessIssuer() string {
	if f := s.prof.accessIssuer; f != nil {
		return f(s)
	}
	return s.oidcIssuer
}

// profileAudience is a token's aud under the profile, and whether it has one.
func (s *Server) profileAudience(kind claimKind, c *store.Client, u *store.User, api *apiTarget, def string) (string, bool) {
	if f := s.prof.audience; f != nil {
		return f(s, kind, c, u, api, def)
	}
	return def, true
}

// profileLogoutParams runs the profile's logout parameter hook, if any.
func (s *Server) profileLogoutParams(form url.Values) (final string, handled bool, refusal string) {
	if f := s.prof.logoutParams; f != nil {
		return f(s, form)
	}
	return "", false, ""
}

// profileRefreshWithoutOffline reports whether the profile issues refresh
// tokens without offline_access.
func (s *Server) profileRefreshWithoutOffline() bool { return s.prof.refreshWithoutOffline }

// profileRefresh is whether a token response with a user may carry a
// refresh token for scope under the profile.
func (s *Server) profileRefresh(c *store.Client, o tokenOpts, scope string) bool {
	if f := s.prof.refreshPolicy; f != nil {
		if issue, decided := f(s, c, o); decided {
			return issue
		}
	}
	return s.profileRefreshWithoutOffline() || slices.Contains(strings.Fields(scope), "offline_access")
}

// tokenErrorCode writes a refused token request that has the AADSTS code
// code (0 for none): in the profile's shape when it has one for the path,
// else IdPify's.
func (s *Server) tokenErrorCode(w http.ResponseWriter, r *http.Request, e oauthError, code int) {
	if f := s.prof.tokenError; f != nil && code != 0 && f(s, w, r, e, code) {
		return
	}
	tokenError(w, e)
}

// refusal names a token endpoint refusal a provider may word its own way
// (profile.refusals).
type refusal string

const (
	refusalUnknownClient refusal = "unknown_client"
	refusalClientSecret  refusal = "client_secret"
	refusalCode          refusal = "code"
	refusalRedirectURI   refusal = "redirect_uri"
	refusalPKCE          refusal = "pkce"
	refusalPKCEMissing   refusal = "pkce_missing"
	refusalPassword      refusal = "password"
	refusalRefresh       refusal = "refresh"
	refusalCertMissing   refusal = "cert_missing"
)

// refuse writes a token endpoint refusal of kind: the profile's wording
// at its own paths, else as tokenErrorCode with code (an AADSTS code, 0
// for none).
func (s *Server) refuse(w http.ResponseWriter, r *http.Request, e oauthError, kind refusal, code int) {
	if p, ok := s.prof.refusals[kind]; ok && s.onProviderSurface(r) {
		e = p
	}
	s.tokenErrorCode(w, r, e, code)
}

// refuseClient writes authenticateClient's refusal e, in the profile's
// wording where it has one.
func (s *Server) refuseClient(w http.ResponseWriter, r *http.Request, e oauthError) {
	switch e {
	case errUnknownClient:
		s.refuse(w, r, e, refusalUnknownClient, 0)
	case errClientSecret:
		s.refuse(w, r, e, refusalClientSecret, 0)
	default:
		tokenError(w, e)
	}
}

// withDefaultScopes is scope with the profile's default scopes added that
// it lacks.
func (s *Server) withDefaultScopes(scope string) string {
	if len(s.prof.defaultScopes) == 0 {
		return scope
	}
	have := strings.Fields(scope)
	for _, d := range s.prof.defaultScopes {
		if !slices.Contains(have, d) {
			have = append(have, d)
		}
	}
	return strings.Join(have, " ")
}

// profileDiscovery runs the profile's discovery hook on the root discovery
// document, if it has one.
func (s *Server) profileDiscovery(doc map[string]any) {
	if f := s.prof.discovery; f != nil {
		f(s, doc)
	}
}

// profileOrganization reads an authorization request's organization
// parameter under the profile: "" and no refusal when it is absent or the
// profile has no organizations.
func (s *Server) profileOrganization(value string) (id, refusal string) {
	if f := s.prof.organization; f != nil && value != "" {
		return f(s, value)
	}
	return "", ""
}

// profileOrgMember reports whether the user may sign in through the
// organization; true without one.
func (s *Server) profileOrgMember(orgID string, u *store.User) bool {
	if f := s.prof.orgMember; f != nil && orgID != "" {
		return f(s, orgID, u)
	}
	return true
}

// profileAuthorize runs the profile's authorization parameter hook, if it
// has one: "" or the error code that refuses the request, and why.
func (s *Server) profileAuthorize(q url.Values, p *Pending) (code, desc string) {
	if f := s.prof.authorize; f != nil {
		return f(s, q, p)
	}
	return "", ""
}

// onProviderSurface reports whether the request came in at one of the
// provider's paths: a profile route, or a root path the profile presents
// as its provider's.
func (s *Server) onProviderSurface(r *http.Request) bool { return s.surface[r.URL.Path] }

// surfacePaths are the paths of the provider surface: every profile
// route's, and the profile's provider root paths.
func (s *Server) surfacePaths() map[string]bool {
	paths := map[string]bool{}
	for _, rt := range s.profileRoutes() {
		path := rt.pattern
		if _, p, ok := strings.Cut(rt.pattern, " "); ok {
			path = p
		}
		// A trailing {$} makes a pattern ending in a slash exact.
		path = strings.TrimSuffix(path, "{$}")
		paths[path] = true
	}
	if f := s.prof.providerRoot; f != nil {
		for _, p := range f(s) {
			paths[p] = true
		}
	}
	return paths
}

// refuseProviderGrant answers a token request at the provider surface whose
// grant the provider lacks, or whose form of it the provider refuses, and
// reports whether it did. It runs before client authentication, so a
// refused grant uses up nothing.
func (s *Server) refuseProviderGrant(w http.ResponseWriter, r *http.Request) bool {
	if !s.onProviderSurface(r) {
		return false
	}
	p, f := s.prof, r.PostForm
	if g := f.Get("grant_type"); p.grants != nil && !slices.Contains(p.grants, g) {
		if p.unsupportedGrant != nil {
			p.unsupportedGrant(s, w, g)
		} else {
			tokenError(w, oauthError{400, "unsupported_grant_type", p.label + " does not offer the grant type " + strconv.Quote(g) + " here"})
		}
		return true
	}
	if p.grantCheck != nil {
		if e := p.grantCheck(s, f); e != nil {
			tokenError(w, *e)
			return true
		}
	}
	return false
}

// providerDiscovery takes out of a discovery document of the provider
// surface what the provider lacks: grant types, the members of grants it
// lacks, noDiscovery members and DPoP.
func (s *Server) providerDiscovery(doc map[string]any) {
	p := s.prof
	// The provider paths ignore the claims parameter (a document that
	// lists its members, as Apple's, has no such member).
	if _, ok := doc["claims_parameter_supported"]; ok {
		doc["claims_parameter_supported"] = false
	}
	lacks := func(g string) bool { return p.grants != nil && !slices.Contains(p.grants, g) }
	if g, ok := doc["grant_types_supported"].([]string); ok {
		doc["grant_types_supported"] = slices.DeleteFunc(slices.Clone(g), func(g string) bool {
			return lacks(g) || slices.Contains(p.hiddenGrants, g)
		})
	}
	if lacks(cibaGrantType) {
		delete(doc, "backchannel_authentication_endpoint")
		delete(doc, "backchannel_token_delivery_modes_supported")
		delete(doc, "backchannel_user_code_parameter_supported")
		delete(doc, "backchannel_authentication_request_signing_alg_values_supported")
	}
	if lacks(deviceGrantType) {
		delete(doc, "device_authorization_endpoint")
	}
	for _, m := range p.noDiscovery {
		delete(doc, m)
	}
	if p.noDPoP {
		delete(doc, "dpop_signing_alg_values_supported")
	}
	if !p.mtls {
		if m, ok := doc["token_endpoint_auth_methods_supported"].([]string); ok {
			doc["token_endpoint_auth_methods_supported"] = slices.DeleteFunc(slices.Clone(m), config.IsMTLSMethod)
		}
		delete(doc, "tls_client_certificate_bound_access_tokens")
	}
	// No emulated provider offers JARM.
	if m, ok := doc["response_modes_supported"].([]string); ok {
		doc["response_modes_supported"] = slices.DeleteFunc(slices.Clone(m), func(m string) bool { return slices.Contains(jarmModes, m) })
	}
	delete(doc, "authorization_signing_alg_values_supported")
	// The providers take only their pushed request URIs (a document that
	// lists its members, as Apple's, has no such member).
	if _, ok := doc["request_uri_parameter_supported"]; ok {
		doc["request_uri_parameter_supported"] = false
	}
	delete(doc, "require_request_uri_registration")
	// No emulated provider signs userinfo or encrypts ID tokens.
	delete(doc, "userinfo_signing_alg_values_supported")
	delete(doc, "id_token_encryption_alg_values_supported")
	delete(doc, "id_token_encryption_enc_values_supported")
}
