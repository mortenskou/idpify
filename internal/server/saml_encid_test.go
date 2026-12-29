package server

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha1"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"html"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/mortenskou/idpify/internal/config"
	"github.com/mortenskou/idpify/internal/saml"
	"github.com/mortenskou/idpify/internal/store"
)

// ---- settings ----

// Spec: saml / Settings stored
func TestEncryptedIdentifierSettingsStored(t *testing.T) {
	t.Parallel()
	_, certPEM := spKeyPair(t)
	const entity = "http://encid.test/metadata"
	e := newEnvCfg(t, func(c *config.Config) {
		c.ServiceProviders = append(c.ServiceProviders, config.SPSeed{EntityID: entity, ACSURLs: []string{"http://encid.test/acs"},
			EncryptionCertificate: certPEM, EncryptNameID: true, EncryptAttributes: true})
	})
	sp, err := e.srv.store.SP(entity)
	if err != nil {
		t.Fatal(err)
	}
	if !sp.EncryptNameID || !sp.EncryptAttributes || sp.EncryptAssertions {
		t.Fatalf("seeded SP: nameid %v, attributes %v, assertions %v", sp.EncryptNameID, sp.EncryptAttributes, sp.EncryptAssertions)
	}
	if enc, err := spEncryption(sp); err != nil || enc == nil {
		t.Fatalf("settings on, assertions off: spEncryption %v %v", enc, err)
	}

	// The admin form shows both settings checked, and saving without them
	// turns both off.
	a, csrf := e.signIn("admin", "admin-pass")
	res, body := a.get("/admin/sps/" + sp.Key())
	for _, name := range []string{"encrypt_nameid", "encrypt_attributes"} {
		if !regexp.MustCompile(`name="` + name + `" checked`).MatchString(body) {
			t.Fatalf("%s not shown as checked (%d)", name, res.StatusCode)
		}
	}
	res, _ = a.post("/admin/sps/"+sp.Key(), url.Values{"csrf": {csrf}, "entity_id": {entity}, "acs_urls": {"http://encid.test/acs"},
		"encryption_certificate": {certPEM}})
	wantRedirect(t, "save", res, "/admin/sps/"+sp.Key()+"?msg=saved")
	sp, _ = e.srv.store.SP(entity)
	if sp.EncryptNameID || sp.EncryptAttributes {
		t.Fatalf("settings still on after saving them off: %+v", sp)
	}
	// And on again from the form.
	res, _ = a.post("/admin/sps/"+sp.Key(), url.Values{"csrf": {csrf}, "entity_id": {entity}, "acs_urls": {"http://encid.test/acs"},
		"encryption_certificate": {certPEM}, "encrypt_nameid": {"on"}, "encrypt_attributes": {"on"}})
	wantRedirect(t, "save on", res, "/admin/sps/"+sp.Key()+"?msg=saved")
	if sp, _ = e.srv.store.SP(entity); !sp.EncryptNameID || !sp.EncryptAttributes {
		t.Fatalf("settings not turned on: %+v", sp)
	}
}

// Seed mode overwrite sets both settings to the file's values.
func TestEncryptedIdentifierSettingsOverwrite(t *testing.T) {
	t.Parallel()
	_, certPEM := spKeyPair(t)
	s, err := tryNew(t, func(c *config.Config) {
		c.SeedMode = config.SeedOverwrite
		c.ServiceProviders = []config.SPSeed{{EntityID: "http://x.test", ACSURLs: []string{"http://x.test/acs"},
			Certificate: certPEM, EncryptNameID: true}}
	})
	if err != nil {
		t.Fatal(err)
	}
	sp, _ := s.store.SP("http://x.test")
	if !sp.EncryptNameID || sp.EncryptAttributes {
		t.Fatalf("created: %+v", sp)
	}
	sp.EncryptNameID, sp.EncryptAttributes = false, true
	if err := s.store.PutSP(sp, sp.EntityID, false); err != nil {
		t.Fatal(err)
	}
	if err := s.seed(s.store); err != nil {
		t.Fatal(err)
	}
	if sp, _ = s.store.SP("http://x.test"); !sp.EncryptNameID || sp.EncryptAttributes {
		t.Fatalf("overwritten: nameid %v attributes %v", sp.EncryptNameID, sp.EncryptAttributes)
	}
}

// Spec: saml / Setting on without a certificate
func TestEncryptedIdentifierSettingWithoutCertificate(t *testing.T) {
	t.Parallel()
	for _, field := range []string{"encrypt_nameid", "encrypt_attributes"} {
		_, err := tryNew(t, func(c *config.Config) {
			sp := config.SPSeed{EntityID: "http://x.test", ACSURLs: []string{"http://x.test/acs"}}
			if field == "encrypt_nameid" {
				sp.EncryptNameID = true
			} else {
				sp.EncryptAttributes = true
			}
			c.ServiceProviders = []config.SPSeed{sp}
		})
		wantErr(t, field+" from the file", err, "sp http://x.test")
		wantErr(t, field+" from the file", err, "no encryption certificate")
	}

	e := newEnv(t)
	a, csrf := e.signIn("admin", "admin-pass")
	for _, field := range []string{"encrypt_nameid", "encrypt_attributes"} {
		res, body := a.post("/admin/sps/new", url.Values{"csrf": {csrf}, "entity_id": {"http://nocert.test/metadata"},
			"acs_urls": {"http://nocert.test/acs"}, field: {"on"}})
		wantStatus(t, field+" in the form", res, body, 400, "no encryption certificate")
		if _, err := e.srv.store.SP("http://nocert.test/metadata"); err == nil {
			t.Fatalf("%s: SP saved without a certificate", field)
		}
	}
	// The same for an existing provider: nothing is saved.
	sp, _ := e.srv.store.SP(spEntity)
	res, body := a.post("/admin/sps/"+sp.Key(), url.Values{"csrf": {csrf}, "entity_id": {spEntity},
		"acs_urls": {sp.ACSURLs[0]}, "encrypt_nameid": {"on"}})
	wantStatus(t, "edit", res, body, 400, "no encryption certificate")
	if got, _ := e.srv.store.SP(spEntity); got.EncryptNameID {
		t.Fatal("setting saved by a refused form")
	}
}

// Spec: saml / Certificate missing at sign-in
func TestEncryptedIdentifiersCertificateMissing(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	b, _ := e.signIn("alice", "alice-pass")
	for _, c := range []struct{ name, cert, want string }{
		{"removed", "", "no encryption certificate is configured"},
		{"unparseable", "garbage", "encryption certificate"},
	} {
		// Stored directly, as the admin form and seeding refuse it.
		e.updateSP(spEntity, func(sp *store.ServiceProvider) {
			sp.EncryptAttributes, sp.Certificate, sp.EncryptionCertificate = true, "", c.cert
		})
		res, body := b.follow(b.get("/saml/idp-init?sp=" + url.QueryEscape(spEntity)))
		wantStatus(t, c.name, res, body, 500, c.want)
		if strings.Contains(body, "SAMLResponse") {
			t.Fatalf("%s: a response was posted without the encryption it needs", c.name)
		}
	}
}

var (
	reXencMethod = regexp.MustCompile(`<xenc:EncryptionMethod Algorithm="([^"]+)">`)
	reXencCipher = regexp.MustCompile(`<xenc:CipherValue>([^<]+)</xenc:CipherValue>`)
	reEncIDEl    = regexp.MustCompile(`(?s)<saml:EncryptedID[ >].*?</saml:EncryptedID>`)
	reEncAttrEl  = regexp.MustCompile(`(?s)<saml:EncryptedAttribute[ >].*?</saml:EncryptedAttribute>`)
)

// decryptEl decrypts one element whose single EncryptedData holds its
// EncryptedKey in KeyInfo, as the IdP writes them: the first EncryptionMethod
// is the content algorithm, the second the key transport, and the key's
// CipherValue comes before the data's.
func decryptEl(t *testing.T, el string, key *rsa.PrivateKey) string {
	t.Helper()
	m, c := reXencMethod.FindAllStringSubmatch(el, -1), reXencCipher.FindAllStringSubmatch(el, -1)
	if len(m) != 2 || len(c) != 2 {
		t.Fatalf("unexpected encrypted element: %.200s", el)
	}
	ek, _ := base64.StdEncoding.DecodeString(c[0][1])
	cv, _ := base64.StdEncoding.DecodeString(c[1][1])
	plain, err := saml.DecryptAssertion(m[0][1], m[1][1], ek, cv, key)
	if err != nil {
		t.Fatalf("decrypt: %v", err)
	}
	return string(plain)
}

// Spec: saml / Encrypted NameID
// Spec: saml / Encrypted attributes
// Spec: saml / Setting off
func TestSAMLEncryptedIdentifiersSSO(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	spKey, spCert := spKeyPair(t)
	b, _ := e.signIn("alice", "alice-pass")
	sso := func(nameID, attributes bool) string {
		t.Helper()
		e.updateSP(spEntity, func(sp *store.ServiceProvider) {
			sp.EncryptionCertificate, sp.EncryptNameID, sp.EncryptAttributes = spCert, nameID, attributes
			sp.EncryptionMethod, sp.KeyTransport = saml.EncAES128CBC, saml.KeyRSAOAEP11
		})
		res, body := b.follow(b.get(ssoURL(authnRequest(saml.NewID(), "", ""), "")))
		if res.StatusCode != 200 {
			t.Fatalf("SSO: %d %s", res.StatusCode, body)
		}
		_, resp, _ := samlResponse(t, body)
		a := reAssertion.FindString(resp)
		if err := saml.VerifyXMLSignature([]byte(a), e.idpCert()); err != nil {
			t.Fatalf("assertion signature: %v", err)
		}
		return resp
	}

	// Off, with a certificate: plain NameID and attributes.
	resp := sso(false, false)
	if !reNameID.MatchString(resp) || strings.Contains(resp, "EncryptedID") || strings.Contains(resp, "EncryptedAttribute") {
		t.Fatalf("settings off: %s", resp)
	}
	plainAttrs := samlAttrs(resp)

	if !strings.Contains(resp, ">eng<") { // so the check below can see a leak
		t.Fatalf("settings off: no >eng< in %s", resp)
	}

	// NameID only.
	resp = sso(true, false)
	ids := reEncIDEl.FindAllString(resp, -1)
	if len(ids) != 1 || strings.Contains(resp, "<saml:NameID") || strings.Contains(resp, "EncryptedAttribute") {
		t.Fatalf("NameID only: %s", resp)
	}
	if got := decryptEl(t, ids[0], spKey); got != `<saml:NameID xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" Format="`+saml.NameIDEmail+`">alice@x.test</saml:NameID>` {
		t.Fatalf("NameID %q", got)
	}
	if !reflectEqual(samlAttrs(resp), plainAttrs) {
		t.Fatal("attributes changed although only the NameID is encrypted")
	}

	// Both: nothing about alice in the clear, and the attributes decrypt to
	// what a provider without the setting gets.
	resp = sso(true, true)
	// ">eng<", not "eng": three letters turn up in the base64 of the
	// ciphertext by chance; the other strings hold characters base64 lacks.
	for _, clear := range []string{"alice@x.test", "<saml:NameID", "<saml:Attribute ", ">eng<", "R&amp;D"} {
		if strings.Contains(resp, clear) {
			t.Fatalf("%q in the clear", clear)
		}
	}
	var decrypted strings.Builder
	encs := reEncAttrEl.FindAllString(resp, -1)
	for _, el := range encs {
		decrypted.WriteString(strings.Replace(decryptEl(t, el, spKey), ` xmlns:saml="`+saml.NSAssertion+`"`, "", 1))
	}
	if len(encs) != len(plainAttrs) || !reflectEqual(samlAttrs(decrypted.String()), plainAttrs) {
		t.Fatalf("decrypted attributes %v, want %v", samlAttrs(decrypted.String()), plainAttrs)
	}
	if decryptEl(t, reEncIDEl.FindString(resp), spKey) == "" {
		t.Fatal("EncryptedID does not decrypt")
	}
}

func reflectEqual(a, b map[string]string) bool {
	if len(a) != len(b) {
		return false
	}
	for k, v := range a {
		if b[k] != v {
			return false
		}
	}
	return true
}

// ---- Single Logout ----

// logoutRequestFor signs alice in at spEntity with the given settings, then
// signs her out at the IdP, and returns the LogoutRequest sent to the SP
// and the NameID element from her assertion (decrypted when encrypted).
func logoutRequestFor(t *testing.T, binding string, encryptNameID bool) (lr, assertionNameID string, spKey *rsa.PrivateKey) {
	t.Helper()
	e := newEnv(t)
	spKey, spCert := spKeyPair(t)
	e.updateSP(spEntity, func(sp *store.ServiceProvider) {
		sp.SLOURL, sp.SLOBinding = "http://sp.test/slo", binding
		sp.EncryptionCertificate, sp.EncryptNameID = spCert, encryptNameID
	})
	b, _ := e.signIn("alice", "alice-pass")
	_, body := b.follow(b.get(ssoURL(authnRequest("_slo1", "", ""), "")))
	_, resp, _ := samlResponse(t, body)
	if encryptNameID {
		assertionNameID = decryptEl(t, reEncIDEl.FindString(resp), spKey)
	} else {
		assertionNameID = reNameID.FindString(resp)
	}
	res, body := b.post("/logout", nil)
	if binding == "post" {
		action, f := samlPost(t, body)
		if action != "http://sp.test/slo" {
			t.Fatalf("logout POST to %q", action)
		}
		lr = b64x(t, f["SAMLRequest"])
		if err := saml.VerifyXMLSignature([]byte(lr), e.idpCert()); err != nil {
			t.Fatalf("LogoutRequest signature: %v", err)
		}
		return lr, assertionNameID, spKey
	}
	loc, _ := url.Parse(res.Header.Get("Location"))
	if loc.Host != "sp.test" {
		t.Fatalf("logout went to %q (%d)", loc, res.StatusCode)
	}
	if signed, err := saml.VerifyRedirectSignature(loc.RawQuery, e.idpCert()); !signed || err != nil {
		t.Fatalf("LogoutRequest query signature: %v %v", signed, err)
	}
	data, err := saml.DecodeRedirect(loc.Query().Get("SAMLRequest"))
	if err != nil {
		t.Fatal(err)
	}
	return string(data), assertionNameID, spKey
}

// Spec: saml / Encrypted NameID in an IdP LogoutRequest
func TestSAMLLogoutRequestEncryptedNameID(t *testing.T) {
	t.Parallel()
	for _, binding := range []string{"redirect", "post"} {
		lr, nameID, spKey := logoutRequestFor(t, binding, true)
		ids := reEncIDEl.FindAllString(lr, -1)
		if len(ids) != 1 || strings.Contains(lr, "<saml:NameID") || strings.Contains(lr, "alice@x.test") {
			t.Fatalf("%s: want one EncryptedID and no NameID: %s", binding, lr)
		}
		if got := decryptEl(t, ids[0], spKey); got != nameID || !strings.Contains(got, ">alice@x.test<") {
			t.Fatalf("%s: EncryptedID decrypts to %q, assertion had %q", binding, got, nameID)
		}
	}
}

// Spec: saml / Plain NameID when the setting is off
func TestSAMLLogoutRequestPlainNameID(t *testing.T) {
	t.Parallel()
	for _, binding := range []string{"post", "redirect"} {
		lr, nameID, _ := logoutRequestFor(t, binding, false)
		if strings.Contains(lr, "EncryptedID") || nameID == "" || !strings.Contains(lr, `Format="`+saml.NameIDEmail+`">alice@x.test</saml:NameID>`) {
			t.Fatalf("%s: want the plain NameID %q: %s", binding, nameID, lr)
		}
	}
}

// A provider whose certificate went away after sign-in can't be sent an
// encrypted NameID: logout goes on and reports it as not confirmed.
func TestSAMLLogoutRequestEncryptionFails(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	_, spCert := spKeyPair(t)
	e.updateSP(spEntity, func(sp *store.ServiceProvider) {
		sp.SLOURL, sp.EncryptionCertificate, sp.EncryptNameID = "http://sp.test/slo", spCert, true
	})
	b, _ := e.signIn("alice", "alice-pass")
	b.follow(b.get(ssoURL(authnRequest("_slo2", "", ""), "")))
	e.updateSP(spEntity, func(sp *store.ServiceProvider) { sp.EncryptionCertificate = "" })
	res, body := b.post("/logout", nil)
	if res.StatusCode != 200 || !strings.Contains(body, "Not confirmed") || !strings.Contains(body, spEntity) {
		t.Fatalf("logout: %d %s", res.StatusCode, body)
	}
	if b.signedIn() {
		t.Fatal("still signed in")
	}
}

// encryptIDTo writes a saml:EncryptedID holding plaintext, encrypted to cert
// with AES-256-GCM and the given key transport URI, using the standard
// library only (no IdP code).
func encryptIDTo(t *testing.T, plaintext string, cert *x509.Certificate, transport string) string {
	t.Helper()
	key := make([]byte, 32)
	rand.Read(key)
	block, _ := aes.NewCipher(key)
	g, _ := cipher.NewGCM(block)
	iv := make([]byte, 12)
	rand.Read(iv)
	ct := g.Seal(iv, iv, []byte(plaintext), nil)
	ek, err := rsa.EncryptOAEP(sha1.New(), rand.Reader, cert.PublicKey.(*rsa.PublicKey), key, nil)
	if err != nil {
		t.Fatal(err)
	}
	b64 := base64.StdEncoding.EncodeToString
	return `<saml:EncryptedID><xenc:EncryptedData xmlns:xenc="http://www.w3.org/2001/04/xmlenc#" Type="http://www.w3.org/2001/04/xmlenc#Element">` +
		`<xenc:EncryptionMethod Algorithm="http://www.w3.org/2009/xmlenc11#aes256-gcm"/>` +
		`<ds:KeyInfo xmlns:ds="http://www.w3.org/2000/09/xmldsig#"><xenc:EncryptedKey><xenc:EncryptionMethod Algorithm="` + transport + `"/>` +
		`<xenc:CipherData><xenc:CipherValue>` + b64(ek) + `</xenc:CipherValue></xenc:CipherData></xenc:EncryptedKey></ds:KeyInfo>` +
		`<xenc:CipherData><xenc:CipherValue>` + b64(ct) + `</xenc:CipherValue></xenc:CipherData></xenc:EncryptedData></saml:EncryptedID>`
}

// sloEnv signs alice in at spEntity, which signs its requests and has a
// Redirect logout URL, and returns her browser, the SP key and the session
// index and NameID from her assertion.
func sloEnv(t *testing.T, more ...func(*config.Config)) (e *env, b *browser, spKey *rsa.PrivateKey, spCertPEM, sessionIndex string) {
	t.Helper()
	e = newEnvCfg(t, chain(more...))
	spKey, spCertPEM = spKeyPair(t)
	b, _ = e.signIn("alice", "alice-pass")
	_, body := b.follow(b.get(ssoURL(authnRequest("_slo3", "", ""), "")))
	_, resp, _ := samlResponse(t, body)
	e.updateSP(spEntity, func(sp *store.ServiceProvider) {
		sp.SLOURL, sp.Certificate, sp.RequireSignedRequests = "http://sp.test/slo", spCertPEM, true
	})
	sessionIndex = regexp.MustCompile(`SessionIndex="([^"]+)"`).FindStringSubmatch(resp)[1]
	return e, b, spKey, spCertPEM, sessionIndex
}

func spLogoutRequest(id, subject, sessionIndex string) string {
	return `<samlp:LogoutRequest ` + samlNS + ` ID="` + id + `" Version="2.0" IssueInstant="` + saml.Instant(time.Now()) +
		`"><saml:Issuer>` + spEntity + `</saml:Issuer>` + subject + `<samlp:SessionIndex>` + sessionIndex + `</samlp:SessionIndex></samlp:LogoutRequest>`
}

const aliceNameID = `<saml:NameID xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" Format="urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress">alice@x.test</saml:NameID>`

// Spec: saml / Encrypted NameID accepted
func TestSAMLSLOEncryptedNameIDAccepted(t *testing.T) {
	t.Parallel()
	for _, transport := range []string{saml.KeyRSAOAEPMGF1P, "own"} {
		e, b, spKey, _, idx := sloEnv(t)
		var subject string
		if transport == "own" {
			// What another IdP-style encryptor writes: our own builder.
			n := saml.BuildLogoutRequest(spEntity, "", "alice@x.test", saml.NameIDEmail, "", time.Now())
			if err := saml.EncryptNameID(n, saml.Encryption{Cert: e.idpCert(), Method: saml.EncAES128CBC, KeyTransport: saml.KeyRSAOAEP11}); err != nil {
				t.Fatal(err)
			}
			subject = reEncIDEl.FindString(n.Canonical())
		} else {
			subject = encryptIDTo(t, aliceNameID, e.idpCert(), transport)
		}
		// Delivered by a client without cookies: matched by SessionIndex and
		// the decrypted NameID.
		q := signedQuery(t, "SAMLRequest", spLogoutRequest("_elr1", subject, idx), "rs", spKey)
		res, body := e.browser().get("/saml/slo?" + q)
		loc, _ := url.Parse(res.Header.Get("Location"))
		if res.StatusCode != 303 || loc.Host != "sp.test" {
			t.Fatalf("%s: %d %s", transport, res.StatusCode, body)
		}
		if signed, err := saml.VerifyRedirectSignature(loc.RawQuery, e.idpCert()); !signed || err != nil {
			t.Fatalf("LogoutResponse signature: %v %v", signed, err)
		}
		data, _ := saml.DecodeRedirect(loc.Query().Get("SAMLResponse"))
		lr, err := saml.ParseLogoutResponse(data)
		if err != nil || lr.InResponseTo != "_elr1" || lr.Status.Code.Value != saml.StatusSuccess {
			t.Fatalf("LogoutResponse %+v %v", lr, err)
		}
		if b.signedIn() {
			t.Fatalf("%s: session still exists", transport)
		}
	}
}

// After a key rotation, a provider may still encrypt to the previous
// certificate: the IdP tries both keys.
func TestSAMLSLOEncryptedNameIDPreviousKey(t *testing.T) {
	t.Parallel()
	e, b, spKey, _, idx := sloEnv(t)
	old := e.idpCert()
	if _, err := e.srv.rotateKeys(); err != nil {
		t.Fatal(err)
	}
	q := signedQuery(t, "SAMLRequest", spLogoutRequest("_elr2", encryptIDTo(t, aliceNameID, old, saml.KeyRSAOAEPMGF1P), idx), "", spKey)
	res, body := e.browser().get("/saml/slo?" + q)
	if res.StatusCode != 303 || b.signedIn() {
		t.Fatalf("previous key: %d %s", res.StatusCode, body)
	}
}

// Spec: saml / Encrypted to another key
// Spec: saml / Unsupported key transport
// Spec: saml / Both NameID and EncryptedID
// Spec: saml / Decrypted content that is not a NameID
func TestSAMLSLOEncryptedNameIDRefused(t *testing.T) {
	t.Parallel()
	_, otherPEM := spKeyPair(t)
	other, _ := saml.ParseCertificate(otherPEM)
	for _, c := range []struct {
		name    string
		subject func(e *env) string
		want    []string
	}{
		{"another key", func(e *env) string { return encryptIDTo(t, aliceNameID, other, saml.KeyRSAOAEPMGF1P) },
			[]string{"Invalid logout request", "could not decrypt the NameID"}},
		{"rsa-1_5", func(e *env) string {
			return encryptIDTo(t, aliceNameID, e.idpCert(), "http://www.w3.org/2001/04/xmlenc#rsa-1_5")
		}, []string{"Invalid logout request", "rsa-1_5", "rsa-oaep-mgf1p", "xmlenc11#rsa-oaep"}},
		{"both", func(e *env) string {
			return `<saml:NameID>alice@x.test</saml:NameID>` + encryptIDTo(t, aliceNameID, e.idpCert(), saml.KeyRSAOAEPMGF1P)
		}, []string{"Invalid logout request", "both a NameID and an EncryptedID"}},
		{"not a NameID", func(e *env) string {
			return encryptIDTo(t, `<saml:Attribute xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" Name="email"><saml:AttributeValue>alice@x.test</saml:AttributeValue></saml:Attribute>`, e.idpCert(), saml.KeyRSAOAEPMGF1P)
		}, []string{"Invalid logout request", "could not decrypt the NameID"}},
		{"two NameIDs", func(e *env) string {
			return encryptIDTo(t, aliceNameID+aliceNameID, e.idpCert(), saml.KeyRSAOAEPMGF1P)
		}, []string{"Invalid logout request", "could not decrypt the NameID"}},
		{"DTD", func(e *env) string {
			return encryptIDTo(t, `<!DOCTYPE n [<!ENTITY a "alice@x.test">]><saml:NameID xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion">&a;</saml:NameID>`, e.idpCert(), saml.KeyRSAOAEPMGF1P)
		}, []string{"Invalid logout request", "could not decrypt the NameID"}},
	} {
		t.Run(c.name, func(t *testing.T) {
			e, b, spKey, _, idx := sloEnv(t)
			q := signedQuery(t, "SAMLRequest", spLogoutRequest("_elr3", c.subject(e), idx), "", spKey)
			res, body := e.browser().get("/saml/slo?" + q)
			for _, w := range c.want {
				wantStatus(t, c.name, res, body, 400, w)
			}
			if !b.signedIn() {
				t.Fatal("session ended by a refused request")
			}
		})
	}
}

// Spec: saml / Ciphertext changed after signing
func TestSAMLSLOEncryptedNameIDAlteredAfterSigning(t *testing.T) {
	t.Parallel()
	e, b, spKey, spCertPEM, idx := sloEnv(t)
	n := saml.BuildLogoutRequest(spEntity, e.ts.URL+"/saml/slo", "alice@x.test", saml.NameIDEmail, idx, time.Now())
	if err := saml.EncryptNameID(n, saml.Encryption{Cert: e.idpCert()}); err != nil {
		t.Fatal(err)
	}
	blk, _ := pem.Decode([]byte(spCertPEM))
	if err := saml.Sign(n, spKey, blk.Bytes); err != nil {
		t.Fatal(err)
	}
	x := n.Canonical()
	// Flip one base64 character of the EncryptedData's CipherValue (the last
	// one in the EncryptedID).
	cvs := reXencCipher.FindAllStringSubmatchIndex(x, -1)
	i := cvs[len(cvs)-1][2] + 5
	flipped := byte('A')
	if x[i] == 'A' {
		flipped = 'B'
	}
	altered := x[:i] + string(flipped) + x[i+1:]
	res, body := e.browser().post("/saml/slo", url.Values{"SAMLRequest": {base64.StdEncoding.EncodeToString([]byte(altered))}})
	wantStatus(t, "altered", res, body, 400, "signature invalid")
	if !b.signedIn() {
		t.Fatal("session ended by an altered request")
	}
	// Unaltered, the same request is accepted.
	res, body = e.browser().post("/saml/slo", url.Values{"SAMLRequest": {base64.StdEncoding.EncodeToString([]byte(x))}})
	if res.StatusCode != 303 || b.signedIn() {
		t.Fatalf("unaltered: %d %s", res.StatusCode, body)
	}
}

// ---- metadata ----

// Spec: saml / Encryption key published
// Spec: saml / Not published by default
func TestSAMLMetadataEncryptionKey(t *testing.T) {
	t.Parallel()
	cert := func(der []byte) string {
		return `<ds:X509Certificate>` + base64.StdEncoding.EncodeToString(der) + `</ds:X509Certificate>`
	}

	e := newEnv(t)
	_, md := e.browser().get("/saml/metadata")
	if strings.Count(md, "<md:KeyDescriptor") != 1 || !strings.Contains(md, `<md:KeyDescriptor use="signing">`) || strings.Contains(md, "EncryptionMethod") {
		t.Fatalf("default metadata: %s", md)
	}

	e = newEnvCfg(t, func(c *config.Config) { c.SAML.PublishEncryptionKey = true })
	_, md = e.browser().get("/saml/metadata")
	enc := between(md, `<md:KeyDescriptor use="encryption">`, `</md:KeyDescriptor>`)
	if strings.Count(md, "<md:KeyDescriptor") != 2 || !strings.Contains(enc, cert(e.srv.keys().current.certDER)) {
		t.Fatalf("published metadata: %s", md)
	}
	for _, alg := range []string{saml.EncAES256GCM, saml.EncAES128GCM, saml.EncAES256CBC, saml.EncAES128CBC, saml.KeyRSAOAEPMGF1P, saml.KeyRSAOAEP11} {
		if !strings.Contains(enc, `<md:EncryptionMethod Algorithm="`+alg+`">`) {
			t.Errorf("encryption key lacks %s", alg)
		}
	}
	if strings.Contains(md, "rsa-1_5") {
		t.Fatal("rsa-1_5 offered")
	}
	// After a rotation the encryption certificate follows the current key.
	if _, err := e.srv.rotateKeys(); err != nil {
		t.Fatal(err)
	}
	_, md = e.browser().get("/saml/metadata")
	enc = between(md, `<md:KeyDescriptor use="encryption">`, `</md:KeyDescriptor>`)
	if strings.Count(md, "<md:KeyDescriptor") != 3 || !strings.Contains(enc, cert(e.srv.keys().current.certDER)) ||
		strings.Contains(enc, cert(e.srv.keys().previous[0].certDER)) {
		t.Fatalf("after rotation: %s", md)
	}
}

func between(s, open, close string) string {
	i := strings.Index(s, open)
	if i < 0 {
		return ""
	}
	j := strings.Index(s[i:], close)
	if j < 0 {
		return ""
	}
	return s[i : i+j+len(close)]
}

// ---- independent cross-check ----

// Spec: saml / Decrypted independently
// Responses with an encrypted NameID and attributes, with and without
// assertion encryption, for every algorithm combination. With SAML_ENC_OUT
// set they are written out, with the SP key, the IdP certificate and the
// expected values, for tools/crosscheck to decrypt with Python's
// cryptography and verify with lxml.
func TestSAMLEncryptedIdentifiersMatrix(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	spKey, spCert := spKeyPair(t)
	b, _ := e.signIn("alice", "alice-pass")
	out := os.Getenv("SAML_ENC_OUT")
	var expected struct {
		NameID       string              `json:"nameid"`
		NameIDFormat string              `json:"nameid_format"`
		Attributes   map[string][]string `json:"attributes"`
	}
	for _, method := range []string{saml.EncAES256GCM, saml.EncAES128GCM, saml.EncAES256CBC, saml.EncAES128CBC} {
		for _, transport := range []string{saml.KeyRSAOAEPMGF1P, saml.KeyRSAOAEP11} {
			for _, nested := range []bool{false, true} {
				e.updateSP(spEntity, func(sp *store.ServiceProvider) {
					sp.EncryptionCertificate, sp.EncryptionMethod, sp.KeyTransport = spCert, method, transport
					sp.EncryptNameID, sp.EncryptAttributes, sp.EncryptAssertions, sp.SignResponse = true, true, nested, nested
				})
				_, body := b.follow(b.get(ssoURL(authnRequest(saml.NewID(), "", ""), "")))
				_, resp, _ := samlResponse(t, body)
				a := reAssertion.FindString(resp)
				if nested {
					if a != "" || strings.Count(resp, "<saml:EncryptedAssertion") != 1 {
						t.Fatal("nested: assertion in the clear")
					}
					a = decryptEl(t, between(resp, "<saml:EncryptedAssertion", "</saml:EncryptedAssertion>"), spKey)
				}
				if err := saml.VerifyXMLSignature([]byte(a), e.idpCert()); err != nil {
					t.Fatalf("assertion signature: %v", err)
				}
				nameID := decryptEl(t, reEncIDEl.FindString(a), spKey)
				m := regexp.MustCompile(`Format="([^"]+)">([^<]+)<`).FindStringSubmatch(nameID)
				expected.NameIDFormat, expected.NameID = m[1], m[2]
				expected.Attributes = map[string][]string{}
				for _, el := range reEncAttrEl.FindAllString(a, -1) {
					attr := decryptEl(t, el, spKey)
					name := regexp.MustCompile(`Name="([^"]+)"`).FindStringSubmatch(attr)[1]
					for _, v := range reAttrVal.FindAllStringSubmatch(attr, -1) {
						expected.Attributes[name] = append(expected.Attributes[name], html.UnescapeString(v[1]))
					}
				}
				if expected.NameID != "alice@x.test" || len(expected.Attributes["groups"]) != 1 || expected.Attributes["dept"][0] != "R&D" {
					t.Fatalf("decrypted values: %+v", expected)
				}
				if out != "" {
					name := fmt.Sprintf("ids-%s-%s-%v.xml", method[strings.Index(method, "#")+1:], transport[strings.Index(transport, "#")+1:], nested)
					if err := os.WriteFile(filepath.Join(out, name), []byte(resp), 0o644); err != nil {
						t.Fatal(err)
					}
				}
			}
		}
	}
	if out != "" {
		j, _ := json.Marshal(expected)
		kb, _ := x509.MarshalPKCS8PrivateKey(spKey)
		for name, data := range map[string][]byte{
			"ids-expected.json": j,
			"ids-sp.key":        pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: kb}),
			"ids-idp.crt":       pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: e.srv.keys().current.certDER}),
		} {
			if err := os.WriteFile(filepath.Join(out, name), data, 0o600); err != nil {
				t.Fatal(err)
			}
		}
	}
}
