package server

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"html/template"
	"io"
	"log"
	"log/slog"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/mortenskou/idpify/internal/config"
	"github.com/mortenskou/idpify/internal/saml"
	"github.com/mortenskou/idpify/internal/store"
)

// ---- helpers ----

// baseConfig loads a minimal valid config and applies mutate.
func baseConfig(t *testing.T, mutate func(*config.Config)) *config.Config {
	t.Helper()
	path := filepath.Join(t.TempDir(), "config.json")
	os.WriteFile(path, []byte(`{"issuer": "http://idp.test", "in_memory": true, "admin": {"username": "admin", "password": "admin-pass"}}`), 0o600)
	cfg, err := config.Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if mutate != nil {
		mutate(cfg)
	}
	return cfg
}

func tryNew(t *testing.T, mutate func(*config.Config)) (*Server, error) {
	t.Helper()
	return New(baseConfig(t, mutate), slog.New(slog.NewTextHandler(io.Discard, nil)))
}

func wantErr(t *testing.T, what string, err error, want string) {
	t.Helper()
	if err == nil || !strings.Contains(err.Error(), want) {
		t.Fatalf("%s: error %v, want one mentioning %q", what, err, want)
	}
}

func ecCertPEM(t *testing.T) (certPEM, keyPEM []byte) {
	t.Helper()
	k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "ec"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &k.PublicKey, k)
	if err != nil {
		t.Fatal(err)
	}
	kb, _ := x509.MarshalPKCS8PrivateKey(k)
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: kb})
}

func fileMode(t *testing.T, path string) os.FileMode {
	t.Helper()
	fi, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	return fi.Mode().Perm()
}

// ---- signing key ----

func TestSigningKeyPersistence(t *testing.T) {
	t.Parallel()
	// Spec: operation / Key in memory
	// In memory: nothing is written, and the certificate matches the key.
	key, der, err := loadOrCreateKey("", "idp.test")
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	if cert.Subject.CommonName != "idp.test" || len(cert.Subject.Organization) != 1 || cert.Subject.Organization[0] != "idpify" ||
		!cert.PublicKey.(*rsa.PublicKey).Equal(&key.PublicKey) || !cert.NotAfter.After(time.Now().AddDate(9, 0, 0)) {
		t.Fatalf("certificate %+v", cert.Subject)
	}
	if err := cert.CheckSignature(cert.SignatureAlgorithm, cert.RawTBSCertificate, cert.Signature); err != nil {
		t.Fatalf("certificate is not self-signed by its key: %v", err)
	}
	if key.N.BitLen() != 2048 {
		t.Fatalf("key size %d", key.N.BitLen())
	}

	// Spec: operation / Key reused
	// On disk: created once, then reused.
	dir := filepath.Join(t.TempDir(), "data")
	keyPath, certPath := filepath.Join(dir, "signing_key.pem"), filepath.Join(dir, "signing_cert.pem")
	k1, c1, err := loadOrCreateKey(dir, "idp.test")
	if err != nil {
		t.Fatal(err)
	}
	if fileMode(t, keyPath) != 0o600 || fileMode(t, dir) != 0o700 {
		t.Fatalf("permissions: key %v dir %v", fileMode(t, keyPath), fileMode(t, dir))
	}
	k2, c2, err := loadOrCreateKey(dir, "other-name")
	if err != nil || !k2.Equal(k1) || string(c2) != string(c1) {
		t.Fatalf("key or certificate changed on reload: %v", err)
	}

	// Spec: operation / Certificate rebuilt
	// The certificate is rebuilt for the existing key when it is missing,
	// unreadable, or belongs to another key (RSA or not).
	otherKey, _ := spKeyPair(t)
	_ = otherKey
	_, otherCert := spKeyPair(t)
	ecCert, ecKey := ecCertPEM(t)
	for name, content := range map[string][]byte{
		"missing":       nil,
		"not PEM":       []byte("garbage"),
		"not a cert":    pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: []byte("garbage")}),
		"another key":   []byte(otherCert),
		"an ECDSA cert": ecCert,
	} {
		if content == nil {
			os.Remove(certPath)
		} else {
			os.WriteFile(certPath, content, 0o644)
		}
		k, c, err := loadOrCreateKey(dir, "idp.test")
		if err != nil || !k.Equal(k1) {
			t.Fatalf("%s: key not kept: %v", name, err)
		}
		pc, err := x509.ParseCertificate(c)
		if err != nil || !pc.PublicKey.(*rsa.PublicKey).Equal(&k1.PublicKey) {
			t.Fatalf("%s: certificate not rebuilt for the key: %v", name, err)
		}
		onDisk, _ := os.ReadFile(certPath)
		if blk, _ := pem.Decode(onDisk); blk == nil || string(blk.Bytes) != string(c) {
			t.Fatalf("%s: rebuilt certificate not written to disk", name)
		}
	}

	// Spec: operation / Damaged key
	// A damaged key file is an error, never silently replaced.
	for name, content := range map[string][]byte{
		"not PEM":   []byte("garbage"),
		"not a key": pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: []byte("garbage")}),
		"not RSA":   ecKey,
	} {
		os.WriteFile(keyPath, content, 0o600)
		if _, _, err := loadOrCreateKey(dir, "idp.test"); err == nil {
			t.Fatalf("%s: damaged key file accepted", name)
		}
		if got, _ := os.ReadFile(keyPath); string(got) != string(content) {
			t.Fatalf("%s: damaged key file was overwritten", name)
		}
	}

	// Spec: operation / Unwritable location
	// Unwritable locations are reported.
	file := filepath.Join(t.TempDir(), "file")
	os.WriteFile(file, nil, 0o600)
	if _, _, err := loadOrCreateKey(filepath.Join(file, "sub"), "x"); err == nil {
		t.Fatal("data dir under a regular file accepted")
	}
	d := t.TempDir()
	os.Mkdir(filepath.Join(d, "signing_key.pem"), 0o700)
	if _, _, err := loadOrCreateKey(d, "x"); err == nil {
		t.Fatal("unwritable key path accepted")
	}
	d = t.TempDir()
	os.Mkdir(filepath.Join(d, "signing_cert.pem"), 0o700)
	if _, _, err := loadOrCreateKey(d, "x"); err == nil {
		t.Fatal("unwritable certificate path accepted")
	}
}

// Spec: operation / Self-signed certificate contents
func TestSelfSignedTLS(t *testing.T) {
	t.Parallel()
	leaf := func(c tls.Certificate) *x509.Certificate {
		t.Helper()
		l, err := x509.ParseCertificate(c.Certificate[0])
		if err != nil {
			t.Fatal(err)
		}
		return l
	}

	// A hostname gets a DNS SAN.
	c, err := SelfSignedTLS("", "idp.localtest.me")
	if err != nil {
		t.Fatal(err)
	}
	l := leaf(c)
	if l.VerifyHostname("idp.localtest.me") != nil || l.VerifyHostname("other.test") == nil || len(l.IPAddresses) != 0 {
		t.Fatalf("hostname certificate: DNS %v IP %v", l.DNSNames, l.IPAddresses)
	}

	// An IP address gets an IP SAN, and the certificate really serves TLS.
	c, err = SelfSignedTLS("", "127.0.0.1")
	if err != nil {
		t.Fatal(err)
	}
	l = leaf(c)
	if l.VerifyHostname("127.0.0.1") != nil || len(l.DNSNames) != 0 {
		t.Fatalf("IP certificate: DNS %v IP %v", l.DNSNames, l.IPAddresses)
	}
	ts := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.Write([]byte("ok")) }))
	ts.TLS = &tls.Config{Certificates: []tls.Certificate{c}}
	ts.Config.ErrorLog = log.New(io.Discard, "", 0) // the refused handshake below is expected
	ts.StartTLS()
	defer ts.Close()
	pool := x509.NewCertPool()
	pool.AddCert(l)
	client := &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: pool}}}
	res, err := client.Get(ts.URL)
	if err != nil {
		t.Fatalf("TLS handshake with the generated certificate: %v", err)
	}
	res.Body.Close()
	// A client that trusts a different certificate refuses it.
	other, _ := SelfSignedTLS("", "127.0.0.1")
	pool2 := x509.NewCertPool()
	pool2.AddCert(leaf(other))
	if _, err := (&http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: pool2}}}).Get(ts.URL); err == nil {
		t.Fatal("certificate accepted by a client that trusts a different one")
	}

	// Persisted and reused; regenerated when the files are damaged.
	dir := filepath.Join(t.TempDir(), "data")
	c1, err := SelfSignedTLS(dir, "idp.test")
	if err != nil {
		t.Fatal(err)
	}
	if fileMode(t, filepath.Join(dir, "tls_key.pem")) != 0o600 {
		t.Fatalf("TLS key permissions %v", fileMode(t, filepath.Join(dir, "tls_key.pem")))
	}
	c2, err := SelfSignedTLS(dir, "ignored-on-reload.test")
	if err != nil || string(c2.Certificate[0]) != string(c1.Certificate[0]) {
		t.Fatalf("TLS certificate changed on reload: %v", err)
	}
	os.WriteFile(filepath.Join(dir, "tls_cert.pem"), []byte("garbage"), 0o644)
	c3, err := SelfSignedTLS(dir, "idp.test")
	if err != nil || string(c3.Certificate[0]) == string(c1.Certificate[0]) || leaf(c3).VerifyHostname("idp.test") != nil {
		t.Fatalf("damaged TLS certificate not regenerated: %v", err)
	}
	if _, err := tls.LoadX509KeyPair(filepath.Join(dir, "tls_cert.pem"), filepath.Join(dir, "tls_key.pem")); err != nil {
		t.Fatalf("regenerated pair on disk is unusable: %v", err)
	}
}

// ---- restart behaviour (file-backed store) ----

func TestRestartKeepsStateAndReappliesAdmin(t *testing.T) {
	t.Parallel()
	dir := filepath.Join(t.TempDir(), "data")
	onDisk := func(c *config.Config) { c.InMemory, c.DataDir = false, dir }

	e1 := newEnvCfg(t, onDisk)
	for _, f := range []string{"store.json", "signing_key.pem", "signing_cert.pem"} {
		if _, err := os.Stat(filepath.Join(dir, f)); err != nil {
			t.Fatalf("%s not written: %v", f, err)
		}
	}
	_, tok := e1.webTokens(webQuery)

	// Changes made at runtime (as the admin UI would).
	alice, admin := e1.user("alice"), e1.user("admin")
	e1.srv.store.UpdateUser(alice.ID, func(u *store.User) error { u.Email, u.Groups = "changed@x.test", []string{"new"}; return nil })
	e1.srv.store.DeleteUser(e1.user("bob").ID)
	e1.setClientFault("web", "expired")
	e1.srv.store.DeleteClient("spa")
	e1.updateSP(spEntity, func(sp *store.ServiceProvider) { sp.Name = "Renamed" })
	hacked, _ := store.HashPassword("hacked-pass")
	e1.srv.store.UpdateUser(admin.ID, func(u *store.User) error {
		u.PasswordHash, u.Disabled, u.Admin, u.Managed, u.Email, u.Name = hacked, true, false, false, "hacked@x.test", "Hacked"
		return nil
	})
	var raw map[string]any
	b, _ := os.ReadFile(filepath.Join(dir, "store.json"))
	if err := json.Unmarshal(b, &raw); err != nil || !strings.Contains(string(b), "changed@x.test") {
		t.Fatalf("store.json after edits: %v", err)
	}

	// Spec: operation / Key reused
	// Restart with the same config.
	e2 := newEnvCfg(t, onDisk)
	if !e2.srv.keys().current.key.Equal(e1.srv.keys().current.key) || string(e2.srv.keys().current.certDER) != string(e1.srv.keys().current.certDER) {
		t.Fatal("signing key or certificate changed across a restart")
	}
	if _, _, err := e2.srv.keys().set.Verify(tok["id_token"].(string)); err != nil {
		t.Fatalf("token from before the restart no longer verifies: %v", err)
	}
	// Spec: operation / Runtime edits survive
	// Edits to existing seed entries survive.
	if u := e2.user("alice"); u.ID != alice.ID || u.Email != "changed@x.test" || strings.Join(u.Groups, ",") != "new" {
		t.Fatalf("alice after restart %+v", u)
	}
	if c, _ := e2.srv.store.Client("web"); c == nil || c.Fault != "expired" {
		t.Fatalf("client edit lost: %+v", c)
	}
	if sp, _ := e2.srv.store.SP(spEntity); sp == nil || sp.Name != "Renamed" {
		t.Fatalf("SP edit lost: %+v", sp)
	}
	// Spec: operation / Deleted entries return
	// Deleted seed entries come back.
	if u := e2.user("bob"); u.ID == "" || !u.TOTPEnabled || u.MFA != store.MFARequired {
		t.Fatalf("bob not re-seeded: %+v", u)
	}
	if c, err := e2.srv.store.Client("spa"); err != nil || !c.Public || c.Secret != "" || c.MFA != store.MFARequired {
		t.Fatalf("spa not re-seeded: %+v %v", c, err)
	}
	// Spec: operation / Admin re-applied
	// The admin block is authoritative.
	a := e2.user("admin")
	if a.ID != admin.ID || !a.Admin || !a.Managed || a.Disabled || a.Email != "admin@x.test" ||
		!store.CheckPassword(a.PasswordHash, "admin-pass") || store.CheckPassword(a.PasswordHash, "hacked-pass") {
		t.Fatalf("admin not re-applied: %+v", a)
	}
	// The config loader defaults the admin's name, so that is re-applied too.
	if a.Name != "Administrator" {
		t.Fatalf("admin name %q", a.Name)
	}
	if !e2.canLogIn("admin", "admin-pass") || e2.canLogIn("admin", "hacked-pass") {
		t.Fatal("admin login after restart")
	}
	// Sessions don't survive (in-memory by design).
	n := 0
	e2.srv.sessions.each(func(string, *Session) { n++ })
	if n != 1 { // the canLogIn above
		t.Fatalf("%d sessions after restart", n)
	}

	// Spec: operation / Admin block changed
	// Restart with a changed admin block.
	e3 := newEnvCfg(t, func(c *config.Config) {
		onDisk(c)
		c.Admin.Password, c.Admin.MFA, c.Admin.Name, c.Admin.Email = "rotated-pass", "required", "Boss", ""
	})
	a = e3.user("admin")
	if !store.CheckPassword(a.PasswordHash, "rotated-pass") || store.CheckPassword(a.PasswordHash, "admin-pass") ||
		a.MFA != store.MFARequired || a.Name != "Boss" || a.Email != "admin@x.test" {
		t.Fatalf("changed admin block not applied: %+v", a)
	}
	// Spec: operation / Unchanged password
	// An unchanged password is not re-hashed on the next start.
	hash := a.PasswordHash
	e4 := newEnvCfg(t, func(c *config.Config) { onDisk(c); c.Admin.Password = "rotated-pass" })
	if a = e4.user("admin"); a.PasswordHash != hash || a.MFA != "" {
		t.Fatalf("admin after an unchanged-password restart: rehashed=%v mfa=%q", a.PasswordHash != hash, a.MFA)
	}
}

// ---- seeding ----

// Spec: operation / Seeded content
func TestSeedContentAndErrors(t *testing.T) {
	t.Parallel()
	_, certPEM := spKeyPair(t)
	s, err := tryNew(t, func(c *config.Config) {
		c.Admin.MFA = "required"
		c.Users = []config.UserSeed{
			{Username: "u1", Password: "pw-one-1", MFA: "required", TOTPSecret: bobSeed, Admin: true, Groups: []string{"g"}, Claims: map[string]any{"k": "v"}},
			{Username: "nopass"},
			{Username: "U1", Password: "ignored-duplicate"},
			{Username: "admin", Password: "ignored-admin-clash"},
			{Username: "odd-mfa", MFA: "sometimes"},
		}
		c.Clients = []config.ClientSeed{
			{ClientID: "pub", Public: true, ClientSecret: "dropped", RedirectURIs: []string{"http://p.test/cb"}, MFA: "none", Fault: "expired"},
			{ClientID: "conf", ClientSecret: "s3cret", RedirectURIs: []string{"http://c.test/cb"}, MFA: "bogus"},
			{ClientID: "conf", ClientSecret: "ignored-duplicate", RedirectURIs: []string{"http://x.test/cb"}},
		}
		c.ServiceProviders = []config.SPSeed{
			{EntityID: "http://a.test", ACSURLs: []string{"http://a.test/acs"}, NameIDFormat: "persistent", MFA: "required",
				Certificate: certPEM, EncryptAssertions: true, EncryptionMethod: "aes128-cbc", KeyTransport: "rsa-oaep",
				SLOURL: "http://a.test/slo", SLOBinding: "POST", SignResponse: true, RequireSignedRequests: true, Fault: "unsigned"},
			{EntityID: "http://b.test", ACSURLs: []string{"http://b.test/acs"}},
			{EntityID: "http://b.test", ACSURLs: []string{"http://ignored.test/acs"}},
		}
	})
	if err != nil {
		t.Fatal(err)
	}
	st := s.store
	admin, _ := st.UserByUsername("admin")
	if !admin.Admin || !admin.Managed || admin.MFA != store.MFARequired || admin.Name != "Administrator" ||
		!store.CheckPassword(admin.PasswordHash, "admin-pass") {
		t.Fatalf("admin %+v", admin)
	}
	u1, _ := st.UserByUsername("u1")
	if !u1.Admin || u1.Managed || u1.MFA != store.MFARequired || !u1.TOTPEnabled || u1.TOTPSecret != bobSeed ||
		!store.CheckPassword(u1.PasswordHash, "pw-one-1") || u1.Groups[0] != "g" || u1.Claims["k"] != "v" {
		t.Fatalf("u1 %+v", u1)
	}
	if u, _ := st.UserByUsername("nopass"); u.PasswordHash != "" || u.TOTPEnabled || u.Admin {
		t.Fatalf("nopass %+v", u)
	}
	if u, _ := st.UserByUsername("odd-mfa"); u.MFA != "" {
		t.Fatalf("unknown user MFA value kept: %q", u.MFA)
	}
	if len(st.Users()) != 4 {
		t.Fatalf("%d users, want 4 (duplicates skipped)", len(st.Users()))
	}
	if c, _ := st.Client("pub"); c.Secret != "" || !c.Public || c.MFA != store.MFANone || c.Fault != "expired" {
		t.Fatalf("pub %+v", c)
	}
	if c, _ := st.Client("conf"); c.Secret != "s3cret" || c.MFA != store.MFAOptional || c.RedirectURIs[0] != "http://c.test/cb" {
		t.Fatalf("conf %+v", c)
	}
	a, _ := st.SP("http://a.test")
	if a.NameIDFormat != saml.NameIDPersistent || a.MFA != store.MFARequired || a.SLOBinding != "post" || !a.SignResponse ||
		!a.RequireSignedRequests || a.Fault != "unsigned" || a.EncryptionMethod != saml.EncAES128CBC || a.KeyTransport != saml.KeyRSAOAEP11 {
		t.Fatalf("SP a %+v", a)
	}
	b, _ := st.SP("http://b.test")
	if b.NameIDFormat != saml.NameIDEmail || b.MFA != store.MFAOptional || b.SLOBinding != "redirect" || b.ACSURLs[0] != "http://b.test/acs" ||
		b.EncryptionMethod != saml.EncAES256GCM || b.KeyTransport != saml.KeyRSAOAEPMGF1P {
		t.Fatalf("SP b %+v", b)
	}

	// Spec: operation / Invalid seed entry
	// Invalid seed data stops startup with a message naming the entry.
	for name, c := range map[string]struct {
		want   string
		mutate func(*config.Config)
	}{
		"bad TOTP seed":   {"user carol", func(c *config.Config) { c.Users = []config.UserSeed{{Username: "carol", TOTPSecret: "not base32!"}} }},
		"blank username":  {"username is required", func(c *config.Config) { c.Users = []config.UserSeed{{Username: " "}} }},
		"blank client ID": {"client_id is required", func(c *config.Config) { c.Clients = []config.ClientSeed{{ClientID: " ", Public: true}} }},
		"bad SP certificate": {"sp http://x.test certificate", func(c *config.Config) {
			c.ServiceProviders = []config.SPSeed{{EntityID: "http://x.test", ACSURLs: []string{"http://x.test/acs"}, Certificate: "garbage"}}
		}},
		"encrypt without cert": {"sp http://x.test", func(c *config.Config) {
			c.ServiceProviders = []config.SPSeed{{EntityID: "http://x.test", ACSURLs: []string{"http://x.test/acs"}, EncryptAssertions: true}}
		}},
		"bad encryption cert": {"encryption certificate", func(c *config.Config) {
			c.ServiceProviders = []config.SPSeed{{EntityID: "http://x.test", ACSURLs: []string{"http://x.test/acs"}, EncryptAssertions: true, EncryptionCertificate: "garbage"}}
		}},
		"blank entity ID": {"entity ID is required", func(c *config.Config) {
			c.ServiceProviders = []config.SPSeed{{EntityID: " ", ACSURLs: []string{"http://x.test/acs"}}}
		}},
		"blank admin username": {"username is required", func(c *config.Config) { c.Admin.Username = " " }},
	} {
		_, err := tryNew(t, c.mutate)
		wantErr(t, name, err, c.want)
		if !strings.Contains(err.Error(), "seeding from config") {
			t.Errorf("%s: error lacks context: %v", name, err)
		}
	}
}

func TestStartupErrors(t *testing.T) {
	t.Parallel()
	// Spec: operation / Corrupt file
	// A corrupt store file.
	dir := t.TempDir()
	os.WriteFile(filepath.Join(dir, "store.json"), []byte("{not json"), 0o600)
	_, err := tryNew(t, func(c *config.Config) { c.InMemory, c.DataDir = false, dir })
	if err == nil {
		t.Fatal("corrupt store.json accepted")
	}
	if b, _ := os.ReadFile(filepath.Join(dir, "store.json")); string(b) != "{not json" {
		t.Fatal("corrupt store.json was overwritten")
	}
	// Spec: operation / Damaged key
	// A corrupt signing key.
	dir = t.TempDir()
	os.WriteFile(filepath.Join(dir, "signing_key.pem"), []byte("garbage"), 0o600)
	_, err = tryNew(t, func(c *config.Config) { c.InMemory, c.DataDir = false, dir })
	wantErr(t, "corrupt signing key", err, "signing key")
	// Spec: operation / In memory
	// in_memory ignores data_dir entirely.
	dir = t.TempDir()
	os.WriteFile(filepath.Join(dir, "signing_key.pem"), []byte("garbage"), 0o600)
	s, err := tryNew(t, func(c *config.Config) { c.InMemory, c.DataDir = true, dir })
	if err != nil || s == nil {
		t.Fatalf("in_memory start with a bad data_dir: %v", err)
	}
	if b, _ := os.ReadFile(filepath.Join(dir, "signing_key.pem")); string(b) != "garbage" {
		t.Fatal("in_memory start touched the data dir")
	}
	if _, err := os.Stat(filepath.Join(dir, "store.json")); err == nil {
		t.Fatal("in_memory start wrote store.json")
	}
}

// Spec: operation / Normalised names
func TestNormalizers(t *testing.T) {
	t.Parallel()
	check := func(name string, fn func(string) string, cases map[string]string) {
		t.Helper()
		for in, want := range cases {
			if got := fn(in); got != want {
				t.Errorf("%s(%q) = %q, want %q", name, in, got, want)
			}
		}
	}
	check("normalizePolicy", normalizePolicy, map[string]string{"required": "required", "none": "none", "optional": "optional", "": "optional", "REQUIRED": "optional", "x": "optional"})
	check("normalizeUserMFA", normalizeUserMFA, map[string]string{"required": "required", "optional": "", "none": "", "": "", "x": ""})
	check("normalizeNameIDFormat", normalizeNameIDFormat, map[string]string{
		"": saml.NameIDEmail, "email": saml.NameIDEmail, "persistent": saml.NameIDPersistent, "transient": saml.NameIDTransient,
		"unspecified": saml.NameIDUnspecified, saml.NameIDPersistent: saml.NameIDPersistent, "urn:custom": "urn:custom"})
	check("normalizeBinding", normalizeBinding, map[string]string{"post": "post", "POST": "post", saml.BindingPOST: "post",
		"redirect": "redirect", "": "redirect", saml.BindingRedirect: "redirect", "soap": "redirect"})
	check("normalizeEncMethod", normalizeEncMethod, map[string]string{
		"": saml.EncAES256GCM, "aes256-gcm": saml.EncAES256GCM, "aes128-gcm": saml.EncAES128GCM, "aes256-cbc": saml.EncAES256CBC,
		"aes128-cbc": saml.EncAES128CBC, saml.EncAES128GCM: saml.EncAES128GCM, saml.EncAES256CBC: saml.EncAES256CBC,
		saml.EncAES128CBC: saml.EncAES128CBC, saml.EncAES256GCM: saml.EncAES256GCM, "des": saml.EncAES256GCM})
	check("normalizeKeyTransport", normalizeKeyTransport, map[string]string{
		"": saml.KeyRSAOAEPMGF1P, "rsa-oaep-mgf1p": saml.KeyRSAOAEPMGF1P, "rsa-oaep": saml.KeyRSAOAEP11,
		saml.KeyRSAOAEP11: saml.KeyRSAOAEP11, saml.KeyRSAOAEPMGF1P: saml.KeyRSAOAEPMGF1P, "rsa1_5": saml.KeyRSAOAEPMGF1P})

	// From the configuration file, unknown values never get this far:
	// loading refuses them, naming the field.
	for field, v := range map[string]string{"mfa": "REQUIRED", "nameid_format": "urn:custom", "slo_binding": "soap",
		"encryption_method": "des", "key_transport": "rsa1_5"} {
		_, err := config.Load(writeTestConfig(t, `{"admin": {"username": "admin", "password": "pw"}, "service_providers": [
			{"entity_id": "sp", "acs_urls": ["https://sp/acs"], "`+field+`": "`+v+`"}]}`))
		if err == nil || !strings.Contains(err.Error(), field) {
			t.Errorf("%s %q from the file: error %v", field, v, err)
		}
	}

	// spEncryption: off, own certificate, fallback to the signing certificate.
	_, certPEM := spKeyPair(t)
	if enc, err := spEncryption(&store.ServiceProvider{}); enc != nil || err != nil {
		t.Fatalf("encryption off: %v %v", enc, err)
	}
	enc, err := spEncryption(&store.ServiceProvider{EncryptAssertions: true, Certificate: certPEM, EncryptionMethod: "aes128-gcm"})
	if err != nil || enc.Cert == nil || enc.Method != saml.EncAES128GCM || enc.KeyTransport != saml.KeyRSAOAEPMGF1P {
		t.Fatalf("fallback to signing certificate: %+v %v", enc, err)
	}
	_, encPEM := spKeyPair(t)
	enc, err = spEncryption(&store.ServiceProvider{EncryptAssertions: true, Certificate: certPEM, EncryptionCertificate: encPEM})
	want, _ := saml.ParseCertificate(encPEM)
	if err != nil || !enc.Cert.Equal(want) {
		t.Fatalf("dedicated encryption certificate not used: %v", err)
	}
}

// ---- small helpers ----

func TestHelpers(t *testing.T) {
	t.Parallel()
	if got := strings.Join(dedupe([]string{"pwd", "", "otp", "pwd", "mfa", "otp"}), ","); got != "pwd,otp,mfa" {
		t.Errorf("dedupe: %s", got)
	}
	if dedupe(nil) == nil {
		t.Error("dedupe(nil) should be an empty, non-nil slice (it is marshalled to JSON)")
	}
	for in, want := range map[string]string{
		"pwd": "pwd", "pwd,otp": "pwd,otp,mfa", "hwk": "hwk", "hwk,user": "hwk,user,mfa", "pwd,hwk": "pwd,hwk,mfa",
		"otp,otp": "otp", "pwd,user": "pwd,user", "pwd,otp,mfa": "pwd,otp,mfa", "": "",
	} {
		var amr []string
		if in != "" {
			amr = strings.Split(in, ",")
		}
		if got := strings.Join(withMFA(amr), ","); got != want {
			t.Errorf("withMFA(%s) = %s, want %s", in, got, want)
		}
	}
	if acrFor([]string{"pwd"}) != "1fa" || acrFor([]string{"pwd", "otp", "mfa"}) != "mfa" {
		t.Error("acrFor")
	}
	if got := strings.Join(splitList(" a, b\r\n\nc ,, d\n"), "|"); got != "a|b|c|d" {
		t.Errorf("splitList: %q", got)
	}
	if splitList("") == nil || len(splitList(" ,\n")) != 0 {
		t.Error("splitList of nothing should be empty and non-nil")
	}
	for in, want := range map[string]string{
		"/x": "/x", "/a/b?c=d": "/a/b?c=d", "": "/account", "x": "/account", "//evil.test": "/account",
		`/\evil.test`: "/account", "https://evil.test/": "/account", `/ok\`: "/account",
	} {
		if got := safeReturn(in); got != want {
			t.Errorf("safeReturn(%q) = %q, want %q", in, got, want)
		}
	}
	if displayName("  ", "fallback") != "fallback" || displayName("Name", "fallback") != "Name" {
		t.Error("displayName")
	}
	if formatAAGUID([]byte("short")) != "" || formatAAGUID(nil) != "" {
		t.Error("formatAAGUID should reject non-16-byte input")
	}
	if got := formatAAGUID([]byte{0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff}); got != "00112233-4455-6677-8899-aabbccddeeff" {
		t.Errorf("formatAAGUID: %s", got)
	}
	u := &store.User{TOTPEnabled: true, Passkeys: []store.Passkey{{ID: "x"}}}
	for amr, want := range map[string][2]bool{"": {true, true}, "otp": {false, true}, "hwk": {true, false}, "otp,hwk": {false, false}} {
		tp, pk := secondFactors(u, strings.Split(amr, ","))
		if [2]bool{tp, pk} != want {
			t.Errorf("secondFactors(%s) = %v %v", amr, tp, pk)
		}
	}
	if tp, pk := secondFactors(&store.User{}, nil); tp || pk {
		t.Error("secondFactors for a user with nothing enrolled")
	}
	// clientIP: IPv6 peers, and garbage.
	for remote, want := range map[string]string{"192.0.2.1:1234": "192.0.2.1", "[2001:db8::1]:443": "2001:db8::1", "no-port": "no-port"} {
		if got := (&Server{cfg: &config.Config{}}).clientIP(&http.Request{RemoteAddr: remote, Header: http.Header{}}); got != want {
			t.Errorf("clientIP(%s) = %s, want %s", remote, got, want)
		}
	}
}

func TestTemplateFuncs(t *testing.T) {
	t.Parallel()
	ago := funcs["ago"].(func(time.Time) string)
	for d, want := range map[time.Duration]string{
		5 * time.Second: "just now", 5 * time.Minute: "5m ago", 3 * time.Hour: "3h ago", 47 * time.Hour: "47h ago", 72 * time.Hour: "3d ago",
	} {
		if got := ago(time.Now().Add(-d)); got != want {
			t.Errorf("ago(%v) = %q, want %q", d, got, want)
		}
	}
	if ago(time.Time{}) != "never" {
		t.Error("ago(zero)")
	}
	fmtTime := funcs["fmtTime"].(func(time.Time) string)
	ts := time.Date(2026, 3, 4, 5, 6, 0, 0, time.Local)
	if fmtTime(time.Time{}) != "—" || fmtTime(ts) != "2026-03-04 05:06" {
		t.Errorf("fmtTime: %q %q", fmtTime(time.Time{}), fmtTime(ts))
	}
	js := funcs["json"].(func(any) string)
	if js(nil) != "" || js(map[string]any{"a": 1}) != "{\n  \"a\": 1\n}" {
		t.Errorf("json: %q", js(map[string]any{"a": 1}))
	}
	if funcs["lines"].(func([]string) string)([]string{"a", "b"}) != "a\nb" {
		t.Error("lines")
	}
	contains := funcs["contains"].(func([]string, string) bool)
	if !contains([]string{"a", "b"}, "b") || contains([]string{"a"}, "b") {
		t.Error("contains")
	}
	if got := funcs["spkey"].(func(string) string)("http://sp.test/metadata"); got != store.SPKey("http://sp.test/metadata") {
		t.Error("spkey")
	}
	svg := string(funcs["qr"].(func(any) template.HTML)("otpauth://totp/x"))
	if !strings.HasPrefix(svg, "<svg") || strings.Contains(svg, "<script") {
		t.Errorf("qr: %.60s", svg)
	}
	// The otpauth URI survives html/template's URL filtering.
	if got := string(otpURL("IdPify", "alice", bobSeed)); !strings.HasPrefix(got, "otpauth://totp/") || !strings.Contains(got, "secret="+bobSeed) {
		t.Errorf("otpURL: %s", got)
	}
}

// ---- TTL cache ----

func TestCache(t *testing.T) {
	t.Parallel()
	c := newCache[*Session]()
	live, dead := &Session{ID: "live"}, &Session{ID: "dead"}
	c.put("live", live, time.Minute)
	c.put("dead", dead, -time.Second)

	if v, ok := c.get("live"); !ok || v != live {
		t.Fatal("get live")
	}
	if v, ok := c.get("dead"); ok || v != nil {
		t.Fatal("get returned an expired entry")
	}
	if _, ok := c.get("missing"); ok {
		t.Fatal("get missing")
	}
	if c.update("dead", func(s *Session) { s.Handle = "changed" }) || dead.Handle != "" {
		t.Fatal("update touched an expired entry")
	}
	if c.update("missing", func(*Session) { t.Fatal("update callback ran for a missing key") }) {
		t.Fatal("update missing")
	}
	if !c.update("live", func(s *Session) { s.Handle = "h" }) || live.Handle != "h" {
		t.Fatal("update live")
	}
	var seen []string
	c.each(func(k string, _ *Session) { seen = append(seen, k) })
	if strings.Join(seen, ",") != "live" {
		t.Fatalf("each visited %v", seen)
	}
	// take is single use, and removes expired entries too.
	if v, ok := c.take("dead"); ok || v != nil {
		t.Fatal("take returned an expired entry")
	}
	if v, ok := c.take("live"); !ok || v != live {
		t.Fatal("take live")
	}
	if _, ok := c.take("live"); ok {
		t.Fatal("take twice")
	}
	if len(c.m) != 0 {
		t.Fatalf("%d entries left", len(c.m))
	}
	// sweep drops only what expired.
	c.put("a", live, time.Minute)
	c.put("b", dead, -time.Second)
	c.put("c", dead, -time.Hour)
	c.sweep()
	if _, ok := c.m["a"]; !ok || len(c.m) != 1 {
		t.Fatalf("after sweep: %d entries", len(c.m))
	}
	c.del("a")
	c.del("a")
	if len(c.m) != 0 {
		t.Fatal("del")
	}
}

func TestServerSweep(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	s := e.srv
	s.sessions.put("old", &Session{}, -time.Second)
	s.sessions.put("new", &Session{}, time.Minute)
	s.flows.put("old", &Flow{}, -time.Second)
	s.pending.put("old", &Pending{}, -time.Second)
	s.codes.put("old", &codeGrant{}, -time.Second)
	s.refresh.put("old", &refreshGrant{}, -time.Second)
	s.logouts.put("old", &logoutState{}, -time.Second)
	s.sweep()
	if n := len(s.sessions.m) + len(s.flows.m) + len(s.pending.m) + len(s.codes.m) + len(s.refresh.m) + len(s.logouts.m); n != 1 {
		t.Fatalf("%d entries left after sweep, want only the live session", n)
	}
	if _, ok := s.sessions.get("new"); !ok {
		t.Fatal("sweep removed a live session")
	}
}

// ---- routes, middleware, rendering ----

func TestMiscRoutesAndHeaders(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	b := e.browser()

	// Spec: operation / Health check and root
	res, body := b.get("/healthz")
	wantStatus(t, "healthz", res, body, 200, "ok")
	res, _ = b.get("/")
	if res.StatusCode != http.StatusFound || res.Header.Get("Location") != "/account" {
		t.Fatalf("/: %d %s", res.StatusCode, res.Header.Get("Location"))
	}
	res, _ = b.get("/no-such-page")
	wantStatus(t, "unknown path", res, "", 404, "")
	res, _ = b.post("/healthz", nil)
	wantStatus(t, "POST to a GET-only route", res, "", 405, "")

	// Spec: operation / Assets served
	// Static assets are embedded and served with sensible types.
	res, body = b.get("/static/app.js")
	if res.StatusCode != 200 || !strings.Contains(res.Header.Get("Content-Type"), "javascript") || !strings.Contains(body, "data-passkey-login") {
		t.Fatalf("app.js: %d %s", res.StatusCode, res.Header.Get("Content-Type"))
	}
	res, _ = b.get("/static/app.css")
	if res.StatusCode != 200 || !strings.Contains(res.Header.Get("Content-Type"), "text/css") {
		t.Fatalf("app.css: %d %s", res.StatusCode, res.Header.Get("Content-Type"))
	}
	// Spec: operation / Path outside static
	res, _ = b.get("/static/../templates/login.html")
	if res.StatusCode == 200 {
		t.Fatal("templates are reachable through /static/")
	}

	// Spec: operation / Headers present
	// Security headers on pages, JSON and static files alike.
	for _, p := range []string{"/login", "/jwks", "/static/app.js", "/no-such-page"} {
		res, _ = b.get(p)
		h := res.Header
		csp := h.Get("Content-Security-Policy")
		if !strings.Contains(csp, "script-src 'self'") || !strings.Contains(csp, "style-src 'self'") || !strings.Contains(csp, "frame-ancestors 'none'") ||
			strings.Contains(csp, "unsafe-inline") || h.Get("X-Content-Type-Options") != "nosniff" || h.Get("X-Frame-Options") != "DENY" ||
			h.Get("Referrer-Policy") != "no-referrer" {
			t.Errorf("%s: security headers %v", p, h)
		}
	}
	// Spec: operation / No inline code
	// Pages are not cacheable, and contain no inline script or style.
	res, body = b.get("/login")
	if res.Header.Get("Cache-Control") != "no-store" {
		t.Errorf("login page Cache-Control %q", res.Header.Get("Cache-Control"))
	}
	if strings.Contains(body, "<script>") || strings.Contains(body, "<style") || strings.Contains(body, ` style="`) || strings.Contains(body, "onclick=") {
		t.Error("login page has inline script or style, which the CSP forbids")
	}

	// Spec: operation / Oversized body
	// Request bodies are capped at 1 MiB.
	big := url.Values{"grant_type": {"client_credentials"}, "pad": {strings.Repeat("x", 1<<20+1)}}
	st, _, out := e.call("POST", "/token", big, basic("web", "web-secret"))
	wantOAuthError(t, "oversized body", st, out, 400, "invalid_request")
}

// Spec: operation / Handler panics
func TestMiddlewareRecoversFromPanics(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	h := e.srv.middleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { panic("boom") }))
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest("GET", "/x", nil))
	if rec.Code != 500 || strings.Contains(rec.Body.String(), "boom") || rec.Header().Get("X-Frame-Options") != "DENY" {
		t.Fatalf("panic response: %d %q", rec.Code, rec.Body.String())
	}
	// The status seen by the logger follows WriteHeader.
	h = e.srv.middleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(418) }))
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest("GET", "/static/x", nil))
	if rec.Code != 418 {
		t.Fatalf("status %d", rec.Code)
	}
}

// Spec: operation / Missing template
func TestRenderEdgeCases(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	rec := httptest.NewRecorder()
	e.srv.render(rec, 200, "no-such-template", page{})
	if rec.Code != 500 || !strings.Contains(rec.Body.String(), "missing template") {
		t.Fatalf("missing template: %d %q", rec.Code, rec.Body.String())
	}
	// A flow that vanished falls back to the login page.
	if got := e.srv.nextURL(httptest.NewRecorder(), httptest.NewRequest("GET", "/login", nil), &Flow{ID: "gone"}); got != "/login" {
		t.Fatalf("nextURL for a missing flow: %s", got)
	}
	// Spec: operation / Reflected value
	// Values are escaped in pages.
	b := e.browser()
	_, body := b.get("/authorize?client_id=" + url.QueryEscape(`"><script>alert(1)</script>`) + "&response_type=code")
	if strings.Contains(body, "<script>alert(1)</script>") {
		t.Fatal("client_id reflected unescaped")
	}
	// A registered redirect URI that can't be parsed is reported, not followed.
	e.srv.store.PutClient(&store.Client{ID: "broken", Secret: "s", RedirectURIs: []string{"http://x.test/%zz"}, MFA: store.MFAOptional}, true)
	res, body := b.get("/authorize?client_id=broken&response_type=token")
	wantStatus(t, "unparsable redirect URI", res, body, 400, "Invalid redirect_uri")
}

// Spec: web-ui / Stored data shown
func TestAdminUserFormShowsStoredData(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	a, _ := e.signIn("admin", "admin-pass")
	alice := e.user("alice")
	res, body := a.get("/admin/users/" + alice.ID)
	if res.StatusCode != 200 || !strings.Contains(body, "<title>alice ·") || !strings.Contains(body, "alice@x.test") ||
		!strings.Contains(body, `&#34;dept&#34;: &#34;R&amp;D&#34;`) || strings.Contains(body, `\u0026`) || !strings.Contains(body, `value="eng"`) {
		t.Fatalf("user form: %d\n%s", res.StatusCode, body)
	}
	// A user without claims gets an empty claims box, not "null".
	res, body = a.get("/admin/users/" + e.user("bob").ID)
	if res.StatusCode != 200 || strings.Contains(body, "null") {
		t.Fatalf("user form without claims: %d", res.StatusCode)
	}
	res, body = a.get("/admin/users/new")
	if res.StatusCode != 200 || !strings.Contains(body, "New user") {
		t.Fatalf("new user form: %d", res.StatusCode)
	}
}

// writeTestConfig writes a configuration file and returns its path.
func writeTestConfig(t *testing.T, body string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "config.json")
	if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

// Every value the admin forms offer is also accepted in the configuration
// file, so the two lists cannot drift apart.
func TestAdminFormValuesLoad(t *testing.T) {
	t.Parallel()
	quote := func(v string) string { b, _ := json.Marshal(v); return string(b) }
	var entries []string
	for _, o := range mfaOptions {
		entries = append(entries, `{"client_id": "mfa-`+o.Value+`", "public": true, "mfa": `+quote(o.Value)+`}`)
	}
	for _, o := range oidcFaults {
		entries = append(entries, `{"client_id": "fault-`+o.Value+`", "client_secret": "s", "redirect_uris": ["https://app/cb"], "fault": `+quote(o.Value)+`}`)
	}
	var sps []string
	n := 0
	add := func(field string, opts []option) {
		for _, o := range opts {
			n++
			sps = append(sps, `{"entity_id": "sp-`+strconv.Itoa(n)+`", "acs_urls": ["https://sp/acs"], "`+field+`": `+quote(o.Value)+`}`)
		}
	}
	add("mfa", mfaOptions)
	add("fault", samlFaults)
	add("nameid_format", nameIDOptions)
	body := `{"admin": {"username": "admin", "password": "pw", "mfa": "required"}, "clients": [` + strings.Join(entries, ",") +
		`], "service_providers": [` + strings.Join(sps, ",") + `]}`
	if _, err := config.Load(writeTestConfig(t, body)); err != nil {
		t.Fatal(err)
	}
}
