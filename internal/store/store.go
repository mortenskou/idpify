// Package store persists users, clients and service providers in a single
// JSON file (or in memory). Fine for a test IdP; not meant for scale.
package store

import (
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"crypto/pbkdf2"
)

var (
	ErrNotFound = errors.New("not found")
	ErrExists   = errors.New("already exists")
)

// MFA policy values.
const (
	MFAOptional = "optional" // prompt for a second factor if the user has one
	MFARequired = "required" // always require a second factor
	MFANone     = "none"     // never prompt for a second factor
)

type User struct {
	ID           string         `json:"id"`
	Username     string         `json:"username"`
	Email        string         `json:"email"`
	Name         string         `json:"name"`
	Groups       []string       `json:"groups,omitempty"`
	Claims       map[string]any `json:"claims,omitempty"`
	PasswordHash string         `json:"password_hash"`
	// CIBAUserCodeHash is the hash of the user's CIBA user code (as
	// passwords are hashed); empty for none.
	CIBAUserCodeHash string `json:"ciba_user_code_hash,omitempty"`
	Admin            bool   `json:"admin,omitempty"`
	Disabled         bool   `json:"disabled,omitempty"`
	// MFA is "required" to force a second factor for this user, else "".
	MFA          string `json:"mfa,omitempty"`
	TOTPSecret   string `json:"totp_secret,omitempty"`
	TOTPEnabled  bool   `json:"totp_enabled,omitempty"`
	TOTPLastStep int64  `json:"totp_last_step,omitempty"`
	// TOTPEnrolledAt is when TOTP was enrolled or first seeded; zero for
	// an enrollment saved before it was recorded.
	TOTPEnrolledAt time.Time `json:"totp_enrolled_at,omitzero"`
	Passkeys       []Passkey `json:"passkeys,omitempty"`
	// Consents maps a client ID to what the user agreed that client may
	// have.
	Consents map[string]Consent `json:"consents,omitempty"`
	// AppleApps are the clients the user authorized under the Apple
	// profile, by client ID: Apple sends the user's name only the first
	// time, and keeps the email choice.
	AppleApps map[string]AppleApp `json:"apple_apps,omitempty"`
	// Managed users come from the config file's admin block.
	Managed bool `json:"managed,omitempty"`
	// SignedUp users made their own account (the Firebase toolkit's
	// accounts:signUp); seeding refuses to take such an account over.
	SignedUp bool `json:"signed_up,omitempty"`
	// SessionsRevokedAt is when all of the user's sessions were last
	// revoked: an access token issued at or before it cannot be exchanged.
	SessionsRevokedAt time.Time `json:"sessions_revoked_at,omitzero"`
	CreatedAt         time.Time `json:"created_at"`
	LastLogin         time.Time `json:"last_login"`
}

// AppleApp is a user's first authorization of a client under the Apple
// profile: the Apple scopes it asked for (name, email), whether the user
// chose Hide My Email, and when.
type AppleApp struct {
	Scope     string    `json:"scope,omitempty"`
	HideEmail bool      `json:"hide_email,omitempty"`
	Created   time.Time `json:"created"`
}

// Consent is a user's agreement that a client may have the given scopes.
type Consent struct {
	Scopes    []string  `json:"scopes"`
	GrantedAt time.Time `json:"granted_at"`
}

// HasSecondFactor reports whether the user can complete MFA.
func (u *User) HasSecondFactor() bool { return u.TOTPEnabled || len(u.Passkeys) > 0 }

type Passkey struct {
	ID           string    `json:"id"` // base64url credential ID
	Name         string    `json:"name"`
	PublicKey    []byte    `json:"public_key"` // PKIX DER
	Alg          int64     `json:"alg"`
	SignCount    uint32    `json:"sign_count"`
	AAGUID       string    `json:"aaguid"`
	UserVerified bool      `json:"user_verified"`
	Backup       bool      `json:"backup_eligible"`
	CreatedAt    time.Time `json:"created_at"`
	LastUsed     time.Time `json:"last_used"`
}

// TLSSubject is a tls_client_auth client's registered certificate
// subject: Kind is subject_dn, san_dns, san_uri, san_ip or san_email.
type TLSSubject struct {
	Kind  string `json:"kind"`
	Value string `json:"value"`
}

// ClaimsWithinScopes is the Client.ClaimsParameter that keeps requested
// claims within the granted scopes.
const ClaimsWithinScopes = "scopes"

type Client struct {
	ID                     string   `json:"client_id"`
	Secret                 string   `json:"client_secret,omitempty"`
	Name                   string   `json:"name"`
	RedirectURIs           []string `json:"redirect_uris"`
	PostLogoutRedirectURIs []string `json:"post_logout_redirect_uris,omitempty"`
	Public                 bool     `json:"public,omitempty"`
	MFA                    string   `json:"mfa"`
	Fault                  string   `json:"fault,omitempty"`
	// Consent makes users agree on a consent page before the client gets
	// their data.
	Consent bool `json:"consent,omitempty"`
	// RequiredScopes are shown fixed on the consent pages, like openid:
	// granted with Allow whenever they are requested.
	RequiredScopes []string `json:"required_scopes,omitempty"`
	// BackchannelLogoutURI receives logout tokens (OpenID Connect
	// Back-Channel Logout); empty for none.
	BackchannelLogoutURI             string `json:"backchannel_logout_uri,omitempty"`
	BackchannelLogoutSessionRequired bool   `json:"backchannel_logout_session_required,omitempty"`
	// FrontchannelLogoutURI is loaded in a hidden frame on the signed-out
	// page (OpenID Connect Front-Channel Logout); empty for none. With
	// FrontchannelLogoutSessionRequired it gets iss and sid.
	FrontchannelLogoutURI             string `json:"frontchannel_logout_uri,omitempty"`
	FrontchannelLogoutSessionRequired bool   `json:"frontchannel_logout_session_required,omitempty"`
	// APIScopes makes the client an API that other clients may get access
	// tokens for; the scope names it exposes.
	APIScopes []string `json:"api_scopes,omitempty"`
	// TokenExchange lets the client exchange a user's access token for one
	// addressed to an API (RFC 8693 and Entra's on-behalf-of).
	TokenExchange bool `json:"token_exchange,omitempty"`
	// ImplicitIDToken and ImplicitAccessToken allow the implicit and hybrid
	// response types that return an ID token or an access token from the
	// authorization endpoint.
	ImplicitIDToken     bool `json:"implicit_id_token,omitempty"`
	ImplicitAccessToken bool `json:"implicit_access_token,omitempty"`
	// JWKS is the client's public signing keys (a JWK set), checked when
	// it is set; AuthMethod is "private_key_jwt" for a client that
	// authenticates with an assertion signed by one of them, "" otherwise.
	JWKS       json.RawMessage `json:"jwks,omitempty"`
	AuthMethod string          `json:"token_endpoint_auth_method,omitempty"`
	// JWKSURI is where the client's public keys are fetched from, instead
	// of JWKS (jwksuri.go in the server).
	JWKSURI string `json:"jwks_uri,omitempty"`
	// RequestURIs are the URLs the client's request objects may be fetched
	// from.
	RequestURIs []string `json:"request_uris,omitempty"`
	// RequireSignedRequestObject refuses authorization requests without a
	// signed request object.
	RequireSignedRequestObject bool `json:"require_signed_request_object,omitempty"`
	// RequirePushedAuthorizationRequests refuses authorization requests
	// that were not pushed to /par first.
	RequirePushedAuthorizationRequests bool `json:"require_pushed_authorization_requests,omitempty"`
	// FAPI makes the client a FAPI 2.0 client: "2.0" (the Security
	// Profile) or "2.0-message-signing" (with Message Signing).
	FAPI string `json:"fapi,omitempty"`
	// DPoPBoundAccessTokens refuses token requests without a DPoP proof;
	// DPoPNonce makes proofs carry a nonce the server issued.
	DPoPBoundAccessTokens bool `json:"dpop_bound_access_tokens,omitempty"`
	DPoPNonce             bool `json:"dpop_nonce,omitempty"`
	// TLSSubject is what a tls_client_auth client's certificate must
	// match; CertBoundTokens binds its access tokens to the certificate
	// (RFC 8705).
	TLSSubject      *TLSSubject `json:"tls_client_auth_subject,omitempty"`
	CertBoundTokens bool        `json:"tls_client_certificate_bound_access_tokens,omitempty"`
	// IDTokenAlg signs the client's ID tokens and logout tokens,
	// AccessTokenAlg the access tokens addressed to it; empty is RS256.
	IDTokenAlg     string `json:"id_token_signed_response_alg,omitempty"`
	AccessTokenAlg string `json:"access_token_signed_response_alg,omitempty"`
	// AuthorizationAlg signs its JARM authorization responses; empty is
	// RS256.
	AuthorizationAlg string `json:"authorization_signed_response_alg,omitempty"`
	// UserinfoAlg makes userinfo a JWT signed with it; empty is JSON.
	UserinfoAlg string `json:"userinfo_signed_response_alg,omitempty"`
	// IDTokenEncAlg and IDTokenEncEnc encrypt its ID tokens to its key
	// with use enc; IDTokenEncEnc empty is A128CBC-HS256.
	IDTokenEncAlg string `json:"id_token_encrypted_response_alg,omitempty"`
	IDTokenEncEnc string `json:"id_token_encrypted_response_enc,omitempty"`
	// AllowedOrigins are origins that may call the client's CORS
	// endpoints besides those of its redirect URIs; AllowAnyOrigin lets
	// every origin except "null" call them.
	AllowedOrigins []string `json:"allowed_origins,omitempty"`
	AllowAnyOrigin bool     `json:"allow_any_origin,omitempty"`
	// EmptyGroups sends "groups": [] for users without groups.
	EmptyGroups bool `json:"empty_groups,omitempty"`
	// ClaimsParameter is how far a claims request reaches: "" (claims)
	// adds requested claims beyond the granted scopes, ClaimsWithinScopes
	// only those a granted scope covers.
	ClaimsParameter string `json:"claims_parameter,omitempty"`
	// BackchannelTokenDeliveryMode is the client's CIBA delivery mode: ""
	// for poll, "ping" to be notified at
	// BackchannelClientNotificationEndpoint (kept, and ignored, on a poll
	// client).
	BackchannelTokenDeliveryMode          string `json:"backchannel_token_delivery_mode,omitempty"`
	BackchannelClientNotificationEndpoint string `json:"backchannel_client_notification_endpoint,omitempty"`
	// BackchannelUserCodeParameter makes the client's CIBA requests carry
	// the user's CIBA user code; BackchannelAuthRequestSigningAlg makes
	// them signed with that algorithm ("" for unsigned allowed).
	BackchannelUserCodeParameter     bool      `json:"backchannel_user_code_parameter,omitempty"`
	BackchannelAuthRequestSigningAlg string    `json:"backchannel_authentication_request_signing_alg,omitempty"`
	CreatedAt                        time.Time `json:"created_at"`
	// Registration is set on clients that registered themselves through
	// dynamic client registration; nil for configured and admin-made ones.
	Registration *Registration `json:"registration,omitempty"`
}

// Registration is what dynamic client registration keeps about a client
// beyond the client itself: the hash of its registration access token, and
// the metadata it registered that the client record has no field for.
type Registration struct {
	TokenSHA256 string   `json:"token_sha256"`
	AuthMethod  string   `json:"token_endpoint_auth_method"`
	GrantTypes  []string `json:"grant_types"`
	// ResponseTypes as registered; empty means ["code"].
	ResponseTypes []string `json:"response_types,omitempty"`
	// SoftwareStatement is the verified software statement registered
	// with, returned unchanged; SoftwareID and SoftwareVersion as given.
	SoftwareStatement string `json:"software_statement,omitempty"`
	SoftwareID        string `json:"software_id,omitempty"`
	SoftwareVersion   string `json:"software_version,omitempty"`
}

type ServiceProvider struct {
	EntityID              string   `json:"entity_id"`
	Name                  string   `json:"name"`
	ACSURLs               []string `json:"acs_urls"`
	NameIDFormat          string   `json:"nameid_format"`
	MFA                   string   `json:"mfa"`
	SignResponse          bool     `json:"sign_response,omitempty"`
	Certificate           string   `json:"certificate,omitempty"`
	RequireSignedRequests bool     `json:"require_signed_requests,omitempty"`
	Fault                 string   `json:"fault,omitempty"`
	// Single Logout endpoint and binding ("redirect" or "post").
	SLOURL     string `json:"slo_url,omitempty"`
	SLOBinding string `json:"slo_binding,omitempty"`
	// SOAP logout endpoint: when set, LogoutRequests go there directly.
	SLOSOAPURL string `json:"slo_soap_url,omitempty"`
	// Assertion encryption. EncryptionCertificate falls back to Certificate.
	EncryptAssertions     bool   `json:"encrypt_assertions,omitempty"`
	EncryptionCertificate string `json:"encryption_certificate,omitempty"`
	EncryptionMethod      string `json:"encryption_method,omitempty"`
	KeyTransport          string `json:"key_transport,omitempty"`
	// Encrypted identifiers (EncryptedID, EncryptedAttribute), with the
	// same certificate and algorithms as assertion encryption.
	EncryptNameID     bool      `json:"encrypt_nameid,omitempty"`
	EncryptAttributes bool      `json:"encrypt_attributes,omitempty"`
	CreatedAt         time.Time `json:"created_at"`
}

// Key returns a URL-safe identifier for the SP (entity IDs are often URLs).
func (sp *ServiceProvider) Key() string { return SPKey(sp.EntityID) }

// SPKey encodes an entity ID for use in URL paths.
func SPKey(entityID string) string { return base64.RawURLEncoding.EncodeToString([]byte(entityID)) }

type data struct {
	Users   map[string]*User            `json:"users"`
	Clients map[string]*Client          `json:"clients"`
	SPs     map[string]*ServiceProvider `json:"service_providers"`
	// Targets are the SCIM provisioning targets, Provisioned what was
	// provisioned to each (provisioning.go).
	Targets     map[string]*ProvisioningTarget `json:"provisioning_targets,omitempty"`
	Provisioned map[string]*Provisioned        `json:"provisioned,omitempty"`
}

type Store struct {
	mu   sync.RWMutex
	path string // empty = in memory
	d    data
	// sync flushes the new file to the disk before it replaces the old
	// one; nil is (*os.File).Sync. Tests replace it.
	sync func(*os.File) error
}

// Open loads (or creates) the store. path "" keeps everything in memory.
func Open(path string) (*Store, error) {
	s := &Store{path: path, d: data{Users: map[string]*User{}, Clients: map[string]*Client{}, SPs: map[string]*ServiceProvider{},
		Targets: map[string]*ProvisioningTarget{}, Provisioned: map[string]*Provisioned{}}}
	if path == "" {
		return s, nil
	}
	b, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return s, s.saveLocked()
	}
	if err != nil {
		return nil, err
	}
	if err := json.Unmarshal(b, &s.d); err != nil {
		return nil, fmt.Errorf("store %s: %w", path, err)
	}
	if s.d.Users == nil {
		s.d.Users = map[string]*User{}
	}
	if s.d.Clients == nil {
		s.d.Clients = map[string]*Client{}
	}
	if s.d.SPs == nil {
		s.d.SPs = map[string]*ServiceProvider{}
	}
	if s.d.Targets == nil {
		s.d.Targets = map[string]*ProvisioningTarget{}
	}
	if s.d.Provisioned == nil {
		s.d.Provisioned = map[string]*Provisioned{}
	}
	return s, nil
}

func (s *Store) saveLocked() error {
	if s.path == "" {
		return nil
	}
	b, err := json.MarshalIndent(s.d, "", "  ")
	if err != nil {
		return err
	}
	tmp := s.path + ".tmp"
	if err := os.MkdirAll(filepath.Dir(s.path), 0o700); err != nil {
		return err
	}
	// Written and synced before the rename, so a crash or power loss
	// leaves the old file or the new one, never an empty or partial one.
	f, err := os.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o600)
	if err != nil {
		return err
	}
	_, err = f.Write(b)
	if err == nil {
		sync := s.sync
		if sync == nil {
			sync = (*os.File).Sync
		}
		err = sync(f)
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		os.Remove(tmp)
		return err
	}
	return os.Rename(tmp, s.path)
}

// commitLocked saves the state. If that fails it runs undo, which must put
// back exactly what the caller changed, so that memory and the file never
// differ. Every mutating method ends here; none calls saveLocked itself.
func (s *Store) commitLocked(undo func()) error {
	if err := s.saveLocked(); err != nil {
		undo()
		return err
	}
	return nil
}

// Replace swaps the whole state for one built by fn on a fresh in-memory
// store, in a single write. If fn fails or the write fails, nothing
// changes.
func (s *Store) Replace(fn func(tmp *Store) error) error {
	tmp, _ := Open("")
	if err := fn(tmp); err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	old := s.d
	s.d = tmp.d
	return s.commitLocked(func() { s.d = old })
}

// restore returns an undo func for one map entry: it puts back the entry
// that was there, or removes the key when there was none.
func restore[T any](m map[string]*T, key string) func() {
	old, existed := m[key]
	return func() {
		if existed {
			m[key] = old
		} else {
			delete(m, key)
		}
	}
}

// copyIn copies a value on its way into the store and reports a value that
// has no JSON form (a NaN in a claim, say). Such a value must never get in:
// it could not be saved, and clone would hand it out as an empty value.
func copyIn[T any](v *T) (*T, error) {
	b, err := json.Marshal(v)
	if err != nil {
		return nil, fmt.Errorf("value cannot be stored: %w", err)
	}
	out := new(T)
	_ = json.Unmarshal(b, out) // b was just produced from a T
	return out, nil
}

// clone copies a stored value on its way out. Stored values came in through
// copyIn, so encoding them cannot fail.
func clone[T any](v *T) *T {
	b, _ := json.Marshal(v)
	out := new(T)
	_ = json.Unmarshal(b, out)
	return out
}

// NewID returns a random hex identifier.
func NewID() string {
	b := make([]byte, 12)
	if _, err := rand.Read(b); err != nil {
		panic(err)
	}
	return hex.EncodeToString(b)
}

// RandomToken returns a URL-safe random string with n bytes of entropy.
func RandomToken(n int) string {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		panic(err)
	}
	return base64.RawURLEncoding.EncodeToString(b)
}

// ---- Users ----

func (s *Store) User(id string) (*User, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	u, ok := s.d.Users[id]
	if !ok {
		return nil, ErrNotFound
	}
	return clone(u), nil
}

func (s *Store) UserByUsername(name string) (*User, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	for _, u := range s.d.Users {
		if strings.EqualFold(u.Username, name) {
			return clone(u), nil
		}
	}
	return nil, ErrNotFound
}

// UserByEmail finds a user by email address, ignoring letter case. When
// several users share the address, the first by username is returned.
func (s *Store) UserByEmail(email string) (*User, error) {
	if email == "" {
		return nil, ErrNotFound
	}
	return s.FindUser(func(u *User) bool { return strings.EqualFold(u.Email, email) })
}

// usernameBefore orders users as Users does: by username, ignoring case.
func usernameBefore(a, b *User) bool {
	return strings.ToLower(a.Username) < strings.ToLower(b.Username)
}

// FindUser returns a copy of the user for which match holds, the first by
// username (ignoring case) when several do, as a scan of Users would; it
// copies only that user. match sees the stored users under the read lock:
// it must not change them, keep them or call the store.
func (s *Store) FindUser(match func(*User) bool) (*User, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	var found *User
	for _, u := range s.d.Users {
		if match(u) && (found == nil || usernameBefore(u, found)) {
			found = u
		}
	}
	if found == nil {
		return nil, ErrNotFound
	}
	return clone(found), nil
}

// MatchUsers returns copies of the users for which match holds, in
// username order; only those are copied. match is as for FindUser.
func (s *Store) MatchUsers(match func(*User) bool) []*User {
	s.mu.RLock()
	defer s.mu.RUnlock()
	var out []*User
	for _, u := range s.d.Users {
		if match(u) {
			out = append(out, clone(u))
		}
	}
	sort.Slice(out, func(i, j int) bool { return usernameBefore(out[i], out[j]) })
	return out
}

// UserCount is the number of users.
func (s *Store) UserCount() int {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return len(s.d.Users)
}

// UserByPasskey finds the user owning a credential ID (base64url).
func (s *Store) UserByPasskey(credID string) (*User, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	for _, u := range s.d.Users {
		for _, p := range u.Passkeys {
			if p.ID == credID {
				return clone(u), nil
			}
		}
	}
	return nil, ErrNotFound
}

func (s *Store) Users() []*User {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]*User, 0, len(s.d.Users))
	for _, u := range s.d.Users {
		out = append(out, clone(u))
	}
	sort.Slice(out, func(i, j int) bool { return usernameBefore(out[i], out[j]) })
	return out
}

// CreateUser inserts a new user; ID and CreatedAt are filled in.
func (s *Store) CreateUser(u *User) (*User, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if strings.TrimSpace(u.Username) == "" {
		return nil, errors.New("username is required")
	}
	for _, e := range s.d.Users {
		if strings.EqualFold(e.Username, u.Username) {
			return nil, ErrExists
		}
	}
	u, err := copyIn(u)
	if err != nil {
		return nil, err
	}
	if u.ID == "" {
		u.ID = NewID()
	}
	// A given creation time is kept (a seed from a snapshot); otherwise
	// the user is created now.
	if u.CreatedAt.IsZero() {
		u.CreatedAt = time.Now().UTC()
	}
	undo := restore(s.d.Users, u.ID)
	s.d.Users[u.ID] = u
	if err := s.commitLocked(undo); err != nil {
		return nil, err
	}
	return clone(u), nil
}

// CreateUsers creates every user in one commit, or none: an empty
// username, a username or ID that is stored or repeated in the batch
// refuses the whole batch, naming the user.
func (s *Store) CreateUsers(batch []*User) ([]*User, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	names, ids := map[string]bool{}, map[string]bool{}
	for _, e := range s.d.Users {
		names[strings.ToLower(e.Username)] = true
		ids[e.ID] = true
	}
	in := make([]*User, 0, len(batch))
	now := time.Now().UTC()
	for _, u := range batch {
		if strings.TrimSpace(u.Username) == "" {
			return nil, errors.New("username is required")
		}
		if names[strings.ToLower(u.Username)] {
			return nil, fmt.Errorf("user %q: %w", u.Username, ErrExists)
		}
		if u.ID != "" && ids[u.ID] {
			return nil, fmt.Errorf("user %q: id %q %w", u.Username, u.ID, ErrExists)
		}
		c, err := copyIn(u)
		if err != nil {
			return nil, fmt.Errorf("user %q: %w", u.Username, err)
		}
		if c.ID == "" {
			c.ID = NewID()
		}
		if c.CreatedAt.IsZero() {
			c.CreatedAt = now
		}
		names[strings.ToLower(c.Username)], ids[c.ID] = true, true
		in = append(in, c)
	}
	old := maps.Clone(s.d.Users)
	for _, u := range in {
		s.d.Users[u.ID] = u
	}
	if err := s.commitLocked(func() { s.d.Users = old }); err != nil {
		return nil, err
	}
	out := make([]*User, len(in))
	for i, u := range in {
		out[i] = clone(u)
	}
	return out, nil
}

// UpdateUser applies fn to the stored user atomically.
func (s *Store) UpdateUser(id string, fn func(*User) error) (*User, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	u, ok := s.d.Users[id]
	if !ok {
		return nil, ErrNotFound
	}
	c := clone(u)
	if err := fn(c); err != nil {
		return nil, err
	}
	c, err := copyIn(c)
	if err != nil {
		return nil, err
	}
	if strings.TrimSpace(c.Username) == "" {
		return nil, errors.New("username is required")
	}
	for oid, e := range s.d.Users {
		if oid != id && strings.EqualFold(e.Username, c.Username) {
			return nil, ErrExists
		}
	}
	undo := restore(s.d.Users, id)
	s.d.Users[id] = c
	if err := s.commitLocked(undo); err != nil {
		return nil, err
	}
	return clone(c), nil
}

func (s *Store) DeleteUser(id string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	u, ok := s.d.Users[id]
	if !ok {
		return ErrNotFound
	}
	if u.Managed {
		return errors.New("the config-managed admin cannot be deleted")
	}
	undo := restore(s.d.Users, id)
	delete(s.d.Users, id)
	return s.commitLocked(undo)
}

// ---- Clients ----

func (s *Store) Client(id string) (*Client, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	c, ok := s.d.Clients[id]
	if !ok {
		return nil, ErrNotFound
	}
	return clone(c), nil
}

func (s *Store) Clients() []*Client {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]*Client, 0, len(s.d.Clients))
	for _, c := range s.d.Clients {
		out = append(out, clone(c))
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out
}

// PutClient creates or replaces a client. When create is true an existing ID
// is an error.
func (s *Store) PutClient(c *Client, create bool) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if strings.TrimSpace(c.ID) == "" {
		return errors.New("client_id is required")
	}
	old, exists := s.d.Clients[c.ID]
	if create && exists {
		return ErrExists
	}
	if !create && !exists {
		return ErrNotFound
	}
	c, err := copyIn(c)
	if err != nil {
		return err
	}
	if exists {
		c.CreatedAt = old.CreatedAt
	} else {
		c.CreatedAt = time.Now().UTC()
	}
	undo := restore(s.d.Clients, c.ID)
	s.d.Clients[c.ID] = c
	return s.commitLocked(undo)
}

// UpdateClient changes a stored client under the store's lock: fn gets a
// copy of the client as it is stored now and changes it, and the result is
// saved unless fn fails. So a change of some settings keeps whatever else
// was saved meanwhile, which a read followed by PutClient would undo.
func (s *Store) UpdateClient(id string, fn func(*Client) error) (*Client, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	old, ok := s.d.Clients[id]
	if !ok {
		return nil, ErrNotFound
	}
	c := clone(old)
	if err := fn(c); err != nil {
		return nil, err
	}
	c, err := copyIn(c)
	if err != nil {
		return nil, err
	}
	c.ID, c.CreatedAt = id, old.CreatedAt
	undo := restore(s.d.Clients, id)
	s.d.Clients[id] = c
	if err := s.commitLocked(undo); err != nil {
		return nil, err
	}
	return clone(c), nil
}

func (s *Store) DeleteClient(id string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.d.Clients[id]; !ok {
		return ErrNotFound
	}
	undos := []func(){restore(s.d.Clients, id)}
	delete(s.d.Clients, id)
	// Every user's consent to the client, and Apple authorization of it,
	// goes with it, in the same write.
	for uid, u := range s.d.Users {
		_, consented := u.Consents[id]
		_, authorized := u.AppleApps[id]
		if !consented && !authorized {
			continue
		}
		undos = append(undos, restore(s.d.Users, uid))
		c := clone(u)
		delete(c.Consents, id)
		delete(c.AppleApps, id)
		s.d.Users[uid] = c
	}
	return s.commitLocked(func() {
		for _, undo := range undos {
			undo()
		}
	})
}

// ---- Service providers ----

func (s *Store) SP(entityID string) (*ServiceProvider, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	sp, ok := s.d.SPs[entityID]
	if !ok {
		return nil, ErrNotFound
	}
	return clone(sp), nil
}

func (s *Store) SPs() []*ServiceProvider {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]*ServiceProvider, 0, len(s.d.SPs))
	for _, sp := range s.d.SPs {
		out = append(out, clone(sp))
	}
	sort.Slice(out, func(i, j int) bool { return out[i].EntityID < out[j].EntityID })
	return out
}

// PutSP creates or replaces an SP. oldEntityID allows renaming on update.
func (s *Store) PutSP(sp *ServiceProvider, oldEntityID string, create bool) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if strings.TrimSpace(sp.EntityID) == "" {
		return errors.New("entity ID is required")
	}
	sp, err := copyIn(sp)
	if err != nil {
		return err
	}
	// A rename touches two keys; both are put back if the save fails.
	undoOld := func() {}
	if create {
		if _, ok := s.d.SPs[sp.EntityID]; ok {
			return ErrExists
		}
		sp.CreatedAt = time.Now().UTC()
	} else {
		old, ok := s.d.SPs[oldEntityID]
		if !ok {
			return ErrNotFound
		}
		if oldEntityID != sp.EntityID {
			if _, ok := s.d.SPs[sp.EntityID]; ok {
				return ErrExists
			}
			undoOld = restore(s.d.SPs, oldEntityID)
			delete(s.d.SPs, oldEntityID)
		}
		sp.CreatedAt = old.CreatedAt
	}
	undoNew := restore(s.d.SPs, sp.EntityID)
	s.d.SPs[sp.EntityID] = sp
	return s.commitLocked(func() { undoNew(); undoOld() })
}

func (s *Store) DeleteSP(entityID string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.d.SPs[entityID]; !ok {
		return ErrNotFound
	}
	undo := restore(s.d.SPs, entityID)
	delete(s.d.SPs, entityID)
	return s.commitLocked(undo)
}

// ---- Passwords (PBKDF2-HMAC-SHA256, stdlib crypto/pbkdf2) ----

const (
	pbkdf2Iter     = 210000
	pbkdf2TestIter = 1000 // the lowest count CheckPassword accepts
)

// testIter, when not zero, is the cost HashPassword uses instead of
// pbkdf2Iter; only FastHashesForTests sets it. (Zero is the default so
// that hashes made while package variables are initialised, such as
// dummyHash, get the real cost.)
var testIter atomic.Int64

// FastHashesForTests makes HashPassword use 1000 iterations until the
// returned function is called, so test suites that seed many servers
// don't spend their time hashing. Only tests may call it (repo_test.go
// checks that no program file does); hashes made with it check like
// any other.
func FastHashesForTests() (restore func()) {
	testIter.Store(pbkdf2TestIter)
	return func() { testIter.Store(0) }
}

// HashPassword returns "pbkdf2-sha256$iter$salt$hash" with the default
// cost.
func HashPassword(pw string) (string, error) { return HashPasswordCost(pw, 0) }

// HashPasswordCost is HashPassword with iter iterations; 0 is the default
// (210,000, or what FastHashesForTests set).
func HashPasswordCost(pw string, iter int) (string, error) {
	salt := make([]byte, 16)
	if _, err := rand.Read(salt); err != nil {
		return "", err
	}
	if iter == 0 {
		iter = pbkdf2Iter
		if n := testIter.Load(); n != 0 {
			iter = int(n)
		}
	}
	dk, err := pbkdf2.Key(sha256.New, pw, salt, iter, 32)
	if err != nil {
		return "", err
	}
	enc := base64.RawStdEncoding
	return fmt.Sprintf("pbkdf2-sha256$%d$%s$%s", iter, enc.EncodeToString(salt), enc.EncodeToString(dk)), nil
}

// ValidHash reports whether hash has the form HashPassword writes and
// CheckPassword can check: pbkdf2-sha256, at least 1000 iterations, a
// salt and a key of at least 16 bytes.
func ValidHash(hash string) bool {
	parts := strings.Split(hash, "$")
	if len(parts) != 4 || parts[0] != "pbkdf2-sha256" {
		return false
	}
	if iter, err := strconv.Atoi(parts[1]); err != nil || iter < 1000 || parts[1] != strconv.Itoa(iter) {
		return false
	}
	enc := base64.RawStdEncoding
	salt, err1 := enc.DecodeString(parts[2])
	key, err2 := enc.DecodeString(parts[3])
	return err1 == nil && err2 == nil && len(salt) > 0 && len(key) >= 16
}

// CheckPassword verifies pw against a stored hash in constant time.
func CheckPassword(hash, pw string) bool {
	parts := strings.Split(hash, "$")
	if len(parts) != 4 || parts[0] != "pbkdf2-sha256" {
		return false
	}
	iter, err := strconv.Atoi(parts[1])
	if err != nil || iter < 1000 {
		return false
	}
	enc := base64.RawStdEncoding
	salt, err1 := enc.DecodeString(parts[2])
	want, err2 := enc.DecodeString(parts[3])
	if err1 != nil || err2 != nil {
		return false
	}
	dk, err := pbkdf2.Key(sha256.New, pw, salt, iter, len(want))
	if err != nil {
		return false
	}
	return subtle.ConstantTimeCompare(dk, want) == 1
}

// IsFAPI reports whether the client follows FAPI 2.0.
func (c *Client) IsFAPI() bool { return c.FAPI != "" }

// FAPIMessageSigning reports whether the client also follows FAPI 2.0
// Message Signing.
func (c *Client) FAPIMessageSigning() bool { return c.FAPI == "2.0-message-signing" }
