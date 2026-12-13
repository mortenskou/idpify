package server

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"math"
	"math/big"
	"net/url"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/mortenskou/idpify/internal/config"
	"github.com/mortenskou/idpify/internal/saml"
	"github.com/mortenskou/idpify/internal/store"
)

// Settings for running IdPify from a pipeline (openspec change
// config-for-pipelines).

// tryPassword submits a password on a fresh login page and returns the
// status, the body and whether a session was created.
func (e *env) tryPassword(user, pw string) (int, string, bool) {
	e.t.Helper()
	b, flow := e.startLogin("/login")
	res, body := b.password(`name="flow" value="`+flow+`"`, user, pw)
	return res.StatusCode, body, b.signedIn()
}

func TestSeedDisabledUser(t *testing.T) {
	t.Parallel()
	e := newEnvCfg(t, func(c *config.Config) {
		c.Users = append(c.Users, config.UserSeed{Username: "dora", Password: "dora-pass", Disabled: true})
	})
	// Spec: operation / Seeded disabled user
	if code, body, signedIn := e.tryPassword("dora", "dora-pass"); code != 401 || !strings.Contains(body, "This account is disabled.") || signedIn {
		t.Fatalf("disabled user: status %d, signed in %v", code, signedIn)
	}
	if !e.user("dora").Disabled {
		t.Fatal("seeded user is not stored as disabled")
	}
	// Spec: operation / Enabled by default
	if !e.canLogIn("alice", "alice-pass") || e.user("alice").Disabled {
		t.Fatal("user seeded without disabled cannot sign in")
	}
}

// subjects signs user in through the web client and returns the ID token's
// sub, then asks for a SAML assertion with a persistent NameID in the same
// session and returns that NameID.
func (e *env) subjects(user, pw string) (sub, nameID string) {
	e.t.Helper()
	b := e.browser()
	q := url.Values{"client_id": {"web"}, "redirect_uri": {"http://app.test/cb"}, "response_type": {"code"},
		"scope": {"openid"}, "state": {"s"}, "nonce": {"n"}}
	_, body := b.follow(b.get("/authorize?" + q.Encode()))
	res, _ := b.follow(b.password(body, user, pw))
	cb := callbackParams(e.t, res)
	st, tok := e.token(url.Values{"grant_type": {"authorization_code"}, "code": {cb.Get("code")}, "redirect_uri": {"http://app.test/cb"}}, "web", "web-secret")
	if st != 200 {
		e.t.Fatalf("token: %d %v", st, tok)
	}
	sub, _ = e.idClaims(tok["id_token"].(string))["sub"].(string)

	req := authnRequest("_p1", "", `<samlp:NameIDPolicy Format="`+saml.NameIDPersistent+`"/>`)
	_, body = b.follow(b.get("/saml/sso?" + url.Values{"SAMLRequest": {deflateB64(req)}}.Encode()))
	_, xml, _ := samlResponse(e.t, body)
	m := reNameID.FindStringSubmatch(xml)
	if m == nil || m[1] != saml.NameIDPersistent {
		e.t.Fatalf("no persistent NameID in %s", xml)
	}
	return sub, m[2]
}

func TestSeedFixedIDs(t *testing.T) {
	t.Parallel()
	fixed := func(c *config.Config) {
		c.Admin.ID = "admin-1"
		c.Users[0].ID = "alice-1"
	}
	// Spec: operation / Same subject on every start
	for i := 0; i < 2; i++ {
		e := newEnvCfg(t, fixed)
		if sub, nameID := e.subjects("alice", "alice-pass"); sub != "alice-1" || nameID != "alice-1" {
			t.Fatalf("start %d: sub %q, NameID %q", i+1, sub, nameID)
		}
		// Spec: operation / Admin with a fixed ID
		if id := e.user("admin").ID; id != "admin-1" {
			t.Fatalf("start %d: admin ID %q", i+1, id)
		}
		// A user without an id still gets a generated one.
		if id := e.user("bob").ID; len(id) != 24 {
			t.Fatalf("generated ID %q", id)
		}
	}

	// Against an existing store: a configured ID that conflicts is refused
	// and nothing is renamed.
	dir := filepath.Join(t.TempDir(), "data")
	onDisk := func(c *config.Config) { c.InMemory, c.DataDir = false, dir }
	e := newEnvCfg(t, onDisk)
	aliceID := e.user("alice").ID
	bob := e.user("bob")

	// Spec: operation / Configured ID differs from the stored one
	_, err := tryNew(t, func(c *config.Config) {
		onDisk(c)
		c.Users = []config.UserSeed{{Username: "alice", ID: "alice-1"}}
	})
	if err == nil || !strings.Contains(err.Error(), `"alice"`) {
		t.Fatalf("changed ID for alice: %v", err)
	}
	// Spec: operation / Configured ID belongs to another user
	_, err = tryNew(t, func(c *config.Config) {
		onDisk(c)
		c.Users = []config.UserSeed{{Username: "carol", ID: bob.ID}}
	})
	if err == nil || !strings.Contains(err.Error(), `"carol"`) {
		t.Fatalf("carol with bob's ID: %v", err)
	}
	// The admin block is checked the same way.
	_, err = tryNew(t, func(c *config.Config) { onDisk(c); c.Admin.ID = "admin-1" })
	if err == nil || !strings.Contains(err.Error(), "admin: configured id") {
		t.Fatalf("changed ID for admin: %v", err)
	}
	e = newEnvCfg(t, onDisk)
	if e.user("alice").ID != aliceID || e.user("bob").ID != bob.ID {
		t.Fatal("a stored user was renamed")
	}
	if _, err := e.srv.store.UserByUsername("carol"); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("carol was created: %v", err)
	}
}

// restarts returns a config hook for an on-disk store in a fresh directory,
// so several servers can be started one after another on the same data.
func restarts(t *testing.T, mode string) func(...func(*config.Config)) *env {
	dir := filepath.Join(t.TempDir(), "data")
	return func(more ...func(*config.Config)) *env {
		return newEnvCfg(t, func(c *config.Config) {
			c.InMemory, c.DataDir, c.SeedMode = false, dir, mode
			for _, m := range more {
				m(c)
			}
		})
	}
}

func TestSeedOverwrite(t *testing.T) {
	t.Parallel()
	start := restarts(t, config.SeedOverwrite)
	e := start()
	alice := e.user("alice")
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	// Runtime edits to seeded entries, and entries made at runtime.
	_, err := e.srv.store.UpdateUser(alice.ID, func(u *store.User) error {
		h, err := store.HashPassword("changed-pass")
		u.PasswordHash, u.Groups, u.Disabled = h, []string{"changed"}, true
		u.Passkeys = append(u.Passkeys, store.Passkey{ID: "pk-1", Name: "Key"})
		return err
	})
	must(err)
	web, _ := e.srv.store.Client("web")
	web.Secret, web.RedirectURIs = "changed-secret", []string{"http://changed.test/cb"}
	must(e.srv.store.PutClient(web, false))
	sp, _ := e.srv.store.SP(spEntity)
	sp.ACSURLs = []string{"http://changed.test/acs"}
	must(e.srv.store.PutSP(sp, spEntity, false))
	_, err = e.srv.store.CreateUser(&store.User{Username: "zed", Email: "zed@x.test", Groups: []string{"z"}})
	must(err)
	must(e.srv.store.PutClient(&store.Client{ID: "extra", Public: true, MFA: store.MFANone}, true))
	zed, _ := e.srv.store.UserByUsername("zed")
	extra, _ := e.srv.store.Client("extra")

	bob := e.user("bob")
	_, err = e.srv.store.UpdateUser(bob.ID, func(u *store.User) error { u.TOTPLastStep = 12345; return nil })
	must(err)

	// Spec: operation / Edits are replaced
	e = start()
	// An unchanged TOTP secret keeps its last used step, so a code used
	// before the restart cannot be used again; so does the password hash.
	if b := e.user("bob"); b.TOTPLastStep != 12345 || b.PasswordHash != bob.PasswordHash {
		t.Fatalf("bob's TOTP step or password hash was reset: %+v", b)
	}
	a := e.user("alice")
	if a.ID != alice.ID || a.Disabled || !reflect.DeepEqual(a.Groups, []string{"eng"}) || len(a.Passkeys) != 1 || !a.CreatedAt.Equal(alice.CreatedAt) {
		t.Fatalf("alice after restart: %+v", a)
	}
	if !store.CheckPassword(a.PasswordHash, "alice-pass") || store.CheckPassword(a.PasswordHash, "changed-pass") {
		t.Fatal("alice's password is not the configured one")
	}
	if web, _ = e.srv.store.Client("web"); web.Secret != "web-secret" || !reflect.DeepEqual(web.RedirectURIs, []string{"http://app.test/cb"}) {
		t.Fatalf("web after restart: %+v", web)
	}
	if sp, _ = e.srv.store.SP(spEntity); !reflect.DeepEqual(sp.ACSURLs, []string{"http://sp.test/acs"}) {
		t.Fatalf("SP after restart: %+v", sp)
	}
	// Spec: operation / Entries not in the file are kept
	if z, err := e.srv.store.UserByUsername("zed"); err != nil || !reflect.DeepEqual(z, zed) {
		t.Fatalf("zed after restart: %+v %v", z, err)
	}
	if x, err := e.srv.store.Client("extra"); err != nil || !reflect.DeepEqual(x, extra) {
		t.Fatalf("extra after restart: %+v %v", x, err)
	}

	// Spec: operation / Changed file applies on restart
	e = start(func(c *config.Config) { c.Clients[0].MFA, c.Clients[0].Fault = "required", "expired" })
	if web, _ = e.srv.store.Client("web"); web.MFA != store.MFARequired || web.Fault != "expired" {
		t.Fatalf("web after a changed file: %+v", web)
	}

	// Spec: operation / Removed setting returns to its default
	if bob := e.user("bob"); !bob.TOTPEnabled || bob.MFA != store.MFARequired {
		t.Fatalf("bob before: %+v", bob)
	}
	e = start(func(c *config.Config) { c.Users[1].TOTPSecret, c.Users[1].MFA = "", "" })
	if bob := e.user("bob"); bob.TOTPEnabled || bob.TOTPSecret != "" || bob.MFA != "" {
		t.Fatalf("bob after removing totp_secret and mfa: %+v", bob)
	}
	if web, _ = e.srv.store.Client("web"); web.MFA != store.MFAOptional || web.Fault != "" {
		t.Fatalf("web after removing mfa and fault: %+v", web)
	}
}

// Spec: operation / Create mode keeps edits
func TestSeedCreateKeepsEdits(t *testing.T) {
	t.Parallel()
	start := restarts(t, config.SeedCreate)
	e := start()
	web, _ := e.srv.store.Client("web")
	web.RedirectURIs = []string{"http://edited.test/cb"}
	if err := e.srv.store.PutClient(web, false); err != nil {
		t.Fatal(err)
	}
	e = start()
	if web, _ = e.srv.store.Client("web"); !reflect.DeepEqual(web.RedirectURIs, []string{"http://edited.test/cb"}) {
		t.Fatalf("edit lost in create mode: %v", web.RedirectURIs)
	}
}

// Spec: operation / Overwrite that cannot be saved
func TestSeedOverwriteFailedSave(t *testing.T) {
	t.Parallel()
	dir := filepath.Join(t.TempDir(), "data")
	onDisk := func(c *config.Config) { c.InMemory, c.DataDir = false, dir }
	e := newEnvCfg(t, onDisk)
	alice := e.user("alice")
	if _, err := e.srv.store.UpdateUser(alice.ID, func(u *store.User) error { u.Groups = []string{"edited"}; return nil }); err != nil {
		t.Fatal(err)
	}
	// A claim with no JSON form makes the store refuse alice's entry, while
	// the admin before it is saved normally.
	_, err := tryNew(t, func(c *config.Config) {
		onDisk(c)
		c.SeedMode = config.SeedOverwrite
		c.Users = []config.UserSeed{{Username: "alice", Password: "alice-pass", Groups: []string{"eng"}, Claims: map[string]any{"bad": math.Inf(1)}}}
	})
	if err == nil || !strings.Contains(err.Error(), "user alice") {
		t.Fatalf("overwrite that cannot be saved: %v", err)
	}
	e = newEnvCfg(t, onDisk)
	if g := e.user("alice").Groups; !reflect.DeepEqual(g, []string{"edited"}) {
		t.Fatalf("stored alice changed by a failed overwrite: %v", g)
	}
}

// writeSigningFiles writes key (PKCS#8, or PKCS#1 when pkcs1) and a
// self-signed certificate for certKey to dir and returns their paths.
func writeSigningFiles(t *testing.T, dir string, key any, certKey *rsa.PrivateKey, pkcs1 bool) (keyPath, certPath string) {
	t.Helper()
	tpl := &x509.Certificate{SerialNumber: big.NewInt(7), Subject: pkix.Name{CommonName: "configured"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(24 * time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &certKey.PublicKey, certKey)
	if err != nil {
		t.Fatal(err)
	}
	var blk *pem.Block
	if rk, ok := key.(*rsa.PrivateKey); ok && pkcs1 {
		blk = &pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(rk)}
	} else {
		b, err := x509.MarshalPKCS8PrivateKey(key)
		if err != nil {
			t.Fatal(err)
		}
		blk = &pem.Block{Type: "PRIVATE KEY", Bytes: b}
	}
	keyPath, certPath = filepath.Join(dir, "signing.key"), filepath.Join(dir, "signing.crt")
	os.WriteFile(keyPath, pem.EncodeToMemory(blk), 0o600)
	os.WriteFile(certPath, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o644)
	return keyPath, certPath
}

func TestConfiguredSigningKey(t *testing.T) {
	t.Parallel()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	keyPath, certPath := writeSigningFiles(t, t.TempDir(), key, key, false)
	certDER, _ := pem.Decode(must(os.ReadFile(certPath)))
	signing := func(c *config.Config) { c.Signing.Key, c.Signing.Certificate = keyPath, certPath }

	jwksKid := func(e *env) string {
		_, body := e.browser().get("/jwks")
		var set struct{ Keys []struct{ Kid string } }
		if err := json.Unmarshal([]byte(body), &set); err != nil || len(set.Keys) != 1 {
			t.Fatalf("jwks %s: %v", body, err)
		}
		return set.Keys[0].Kid
	}

	// Spec: operation / Same key on every start in memory
	e1 := newEnvCfg(t, signing)
	_, tok := e1.token(url.Values{"grant_type": {"client_credentials"}}, "web", "web-secret")
	e2 := newEnvCfg(t, signing)
	if !e1.srv.keys().current.key.Equal(key) || !e2.srv.keys().current.key.Equal(key) || jwksKid(e1) != jwksKid(e2) {
		t.Fatal("the configured key is not used on both starts")
	}
	if _, body := e2.browser().get("/saml/metadata"); !strings.Contains(body, base64.StdEncoding.EncodeToString(certDER.Bytes)) {
		t.Fatal("metadata does not publish the configured certificate")
	}
	if _, _, err := e2.srv.keys().set.Verify(tok["access_token"].(string)); err != nil {
		t.Fatalf("token from the first start does not verify on the second: %v", err)
	}

	// Spec: operation / Data directory untouched
	dir := filepath.Join(t.TempDir(), "data")
	e := newEnvCfg(t, func(c *config.Config) { signing(c); c.InMemory, c.DataDir = false, dir })
	if !e.srv.keys().current.key.Equal(key) {
		t.Fatal("configured key not used with on-disk storage")
	}
	for _, f := range []string{"signing_key.pem", "signing_cert.pem"} {
		if _, err := os.Stat(filepath.Join(dir, f)); !os.IsNotExist(err) {
			t.Fatalf("%s written to the data directory: %v", f, err)
		}
	}

	// Spec: operation / PKCS#1 key
	k1, c1 := writeSigningFiles(t, t.TempDir(), key, key, true)
	if e := newEnvCfg(t, func(c *config.Config) { c.Signing.Key, c.Signing.Certificate = k1, c1 }); !e.srv.keys().current.key.Equal(key) {
		t.Fatal("PKCS#1 key not used")
	}

	// Spec: operation / Certificate for another key
	other, _ := rsa.GenerateKey(rand.Reader, 2048)
	k2, c2 := writeSigningFiles(t, t.TempDir(), key, other, false)
	_, err = tryNew(t, func(c *config.Config) { c.Signing.Key, c.Signing.Certificate = k2, c2 })
	wantErr(t, "certificate for another key", err, "does not match")

	// Spec: operation / Unusable key file
	small, _ := rsa.GenerateKey(rand.Reader, 1024)
	ec, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	k3, _ := writeSigningFiles(t, t.TempDir(), small, small, false)
	k4, _ := writeSigningFiles(t, t.TempDir(), ec, key, false)
	notPEM := filepath.Join(t.TempDir(), "not.pem")
	os.WriteFile(notPEM, []byte("garbage"), 0o600)
	for name, path := range map[string]string{"missing": filepath.Join(t.TempDir(), "missing.pem"), "not PEM": notPEM, "1024-bit": k3, "EC": k4} {
		_, err := tryNew(t, func(c *config.Config) { c.Signing.Key, c.Signing.Certificate = path, certPath })
		if err == nil || !strings.Contains(err.Error(), path) {
			t.Errorf("%s key: error %v does not name the file", name, err)
		}
	}
}

func must[T any](v T, err error) T {
	if err != nil {
		panic(err)
	}
	return v
}
