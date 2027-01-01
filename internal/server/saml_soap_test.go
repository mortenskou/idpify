package server

import (
	"crypto/rsa"
	"crypto/x509"
	"encoding/pem"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/mortenskou/idpify/internal/config"
	"github.com/mortenskou/idpify/internal/saml"
	"github.com/mortenskou/idpify/internal/store"
)

// ---- the SOAP logout URL setting ----

// Spec: saml / SOAP URL configured
func TestSOAPLogoutURLSeeded(t *testing.T) {
	t.Parallel()
	const entity = "http://soapsp.test/metadata"
	seedSP := config.SPSeed{EntityID: entity, ACSURLs: []string{"http://soapsp.test/acs"},
		SLOURL: "https://sp.test/slo", SLOBinding: "post", SLOSOAPURL: "https://sp.test/slo/soap"}
	e := newEnvCfg(t, func(c *config.Config) { c.ServiceProviders = append(c.ServiceProviders, seedSP) })
	sp, err := e.srv.store.SP(entity)
	if err != nil {
		t.Fatal(err)
	}
	if sp.SLOSOAPURL != "https://sp.test/slo/soap" || sp.SLOURL != "https://sp.test/slo" || sp.SLOBinding != "post" {
		t.Fatalf("stored %+v", sp)
	}
	if other, _ := e.srv.store.SP(spEntity); other.SLOSOAPURL != "" {
		t.Fatalf("default not empty: %q", other.SLOSOAPURL)
	}

	// overwrite sets it back to the file's value on every start.
	s, err := tryNew(t, func(c *config.Config) {
		c.SeedMode = config.SeedOverwrite
		c.ServiceProviders = []config.SPSeed{seedSP}
	})
	if err != nil {
		t.Fatal(err)
	}
	sp, _ = s.store.SP(entity)
	sp.SLOSOAPURL = "https://changed.test/soap"
	if err := s.store.PutSP(sp, entity, false); err != nil {
		t.Fatal(err)
	}
	if err := s.seed(s.store); err != nil {
		t.Fatal(err)
	}
	if sp, _ = s.store.SP(entity); sp.SLOSOAPURL != "https://sp.test/slo/soap" {
		t.Fatalf("overwrite: %q", sp.SLOSOAPURL)
	}
}

// Spec: saml / SOAP URL in the admin form
func TestSOAPLogoutURLAdminForm(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	a, csrf := e.signIn("admin", "admin-pass")
	res, body := a.get("/admin/sps/new")
	if res.StatusCode != 200 || !strings.Contains(body, `name="slo_soap_url"`) {
		t.Fatalf("form has no SOAP logout URL field (%d)", res.StatusCode)
	}
	res, _ = a.post("/admin/sps/new", url.Values{"csrf": {csrf}, "entity_id": {"http://soap1.test/metadata"},
		"acs_urls": {"http://soap1.test/acs"}, "slo_soap_url": {" https://sp.test/slo/soap "}})
	sp, err := e.srv.store.SP("http://soap1.test/metadata")
	if err != nil {
		t.Fatalf("not saved (%d): %v", res.StatusCode, err)
	}
	wantRedirect(t, "create", res, "/admin/sps/"+sp.Key()+"?msg=created")
	if sp.SLOSOAPURL != "https://sp.test/slo/soap" {
		t.Fatalf("stored %q", sp.SLOSOAPURL)
	}
	_, body = a.get("/admin/sps/" + sp.Key())
	if !strings.Contains(body, `value="https://sp.test/slo/soap"`) {
		t.Fatal("edit form does not show the SOAP logout URL")
	}

	for _, bad := range []string{"ftp://sp.test/slo", "/slo/soap"} {
		res, body = a.post("/admin/sps/new", url.Values{"csrf": {csrf}, "entity_id": {"http://soap2.test/metadata"},
			"acs_urls": {"http://soap2.test/acs"}, "slo_soap_url": {bad}})
		wantStatus(t, bad, res, body, 400, "SOAP logout URL")
		if _, err := e.srv.store.SP("http://soap2.test/metadata"); err == nil {
			t.Fatalf("%s: saved", bad)
		}
	}
}

// ---- metadata ----

// Spec: saml / SOAP endpoint in metadata
func TestSOAPEndpointInMetadata(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	_, md := e.browser().get("/saml/metadata")
	redirect := `<md:SingleLogoutService Binding="` + saml.BindingRedirect + `" Location="` + e.ts.URL + `/saml/slo">`
	post := `<md:SingleLogoutService Binding="` + saml.BindingPOST + `" Location="` + e.ts.URL + `/saml/slo">`
	soap := `<md:SingleLogoutService Binding="urn:oasis:names:tc:SAML:2.0:bindings:SOAP" Location="` + e.ts.URL + `/saml/slo/soap">`
	i, j, k := strings.Index(md, redirect), strings.Index(md, post), strings.Index(md, soap)
	if i < 0 || j < i || k < j || strings.Count(md, "<md:SingleLogoutService") != 3 {
		t.Fatalf("logout services out of order (%d %d %d):\n%s", i, j, k, md)
	}
}

// Spec: saml / SOAP-only logout endpoint
// Spec: saml / Front-channel and SOAP endpoints
func TestSOAPMetadataImport(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	a, csrf := e.signIn("admin", "admin-pass")
	md := func(entity, slo string) string {
		return `<md:EntityDescriptor xmlns:md="urn:oasis:names:tc:SAML:2.0:metadata" entityID="` + entity + `">` +
			`<md:SPSSODescriptor protocolSupportEnumeration="urn:oasis:names:tc:SAML:2.0:protocol">` + slo +
			`<md:AssertionConsumerService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST" Location="http://md.test/acs" index="0"/>` +
			`</md:SPSSODescriptor></md:EntityDescriptor>`
	}
	soapSLO := `<md:SingleLogoutService Binding="urn:oasis:names:tc:SAML:2.0:bindings:SOAP" Location="https://md.test/slo/soap"/>`
	redirectSLO := `<md:SingleLogoutService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Redirect" Location="https://md.test/slo"/>`

	a.post("/admin/sps/new", url.Values{"csrf": {csrf}, "metadata": {md("http://soaponly.test", soapSLO)}})
	sp, err := e.srv.store.SP("http://soaponly.test")
	if err != nil || sp.SLOSOAPURL != "https://md.test/slo/soap" || sp.SLOURL != "" {
		t.Fatalf("SOAP-only import: %+v %v", sp, err)
	}
	a.post("/admin/sps/new", url.Values{"csrf": {csrf}, "metadata": {md("http://both.test", soapSLO+redirectSLO)}})
	sp, err = e.srv.store.SP("http://both.test")
	if err != nil || sp.SLOSOAPURL != "" || sp.SLOURL != "https://md.test/slo" || sp.SLOBinding != "redirect" {
		t.Fatalf("front-channel and SOAP import: %+v %v", sp, err)
	}
	// An imported SOAP location is checked like a typed one.
	res, body := a.post("/admin/sps/new", url.Values{"csrf": {csrf}, "metadata": {md("http://ftp.test",
		strings.Replace(soapSLO, "https://md.test/slo/soap", "ftp://md.test/slo", 1))}})
	wantStatus(t, "imported ftp SOAP URL", res, body, 400, "SOAP logout URL")
}

// ---- a service provider with a SOAP logout endpoint ----

type soapCall struct {
	Method, ContentType, SOAPAction, Body string
	Header                                http.Header
}

// soapSP is an httptest server acting as a SAML SP's SOAP logout endpoint.
// It records each request and answers with reply, by default a LogoutResponse
// Success to the request, signed with the SP's key.
type soapSP struct {
	t       *testing.T
	ts      *httptest.Server
	entity  string
	key     *rsa.PrivateKey
	certPEM string
	certDER []byte
	mu      sync.Mutex
	calls   []soapCall
	reply   func(p *soapSP, req *saml.LogoutRequest, w http.ResponseWriter)
	done    chan struct{} // closed when the test ends
}

func newSOAPSP(t *testing.T, entity string) *soapSP {
	t.Helper()
	p := &soapSP{t: t, entity: entity, done: make(chan struct{})}
	p.key, p.certPEM = spKeyPair(t)
	blk, _ := pem.Decode([]byte(p.certPEM))
	p.certDER = blk.Bytes
	p.ts = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		p.mu.Lock()
		p.calls = append(p.calls, soapCall{r.Method, r.Header.Get("Content-Type"), r.Header.Get("SOAPAction"), string(body), r.Header.Clone()})
		reply := p.reply
		p.mu.Unlock()
		var req *saml.LogoutRequest
		if m, err := saml.ParseSOAP(body); err == nil {
			req, _ = m.LogoutRequest()
		}
		if reply == nil {
			reply = func(p *soapSP, req *saml.LogoutRequest, w http.ResponseWriter) {
				p.write(w, p.answer(req.ID, p.entity, saml.StatusSuccess, p.key))
			}
		}
		reply(p, req, w)
	}))
	t.Cleanup(p.ts.Close)
	t.Cleanup(func() { close(p.done) }) // runs first: lets slow handlers end
	return p
}

func (p *soapSP) url() string { return p.ts.URL + "/slo/soap" }

func (p *soapSP) set(f func(p *soapSP)) {
	p.mu.Lock()
	defer p.mu.Unlock()
	f(p)
}

func (p *soapSP) received() []soapCall {
	p.mu.Lock()
	defer p.mu.Unlock()
	return append([]soapCall(nil), p.calls...)
}

// answer is a SOAP envelope with a LogoutResponse, signed with key unless
// key is nil.
func (p *soapSP) answer(inResponseTo, issuer, status string, key *rsa.PrivateKey) string {
	n := saml.BuildLogoutResponse(issuer, "", inResponseTo, status, "", time.Now())
	if key != nil {
		if err := saml.Sign(n, key, p.certDER); err != nil {
			p.t.Error(err)
		}
	}
	return saml.SOAPEnvelope(n)
}

func (p *soapSP) write(w http.ResponseWriter, envelope string) {
	w.Header().Set("Content-Type", "text/xml; charset=utf-8")
	io.WriteString(w, envelope)
}

// request checks that the SP received exactly one SOAP call holding a
// LogoutRequest signed by the IdP and returns that request.
func (p *soapSP) request(e *env) *saml.LogoutRequest {
	p.t.Helper()
	calls := p.received()
	if len(calls) != 1 {
		p.t.Fatalf("%s received %d SOAP calls, want 1", p.entity, len(calls))
	}
	c := calls[0]
	if c.Method != http.MethodPost || !strings.HasPrefix(c.ContentType, "text/xml") || c.SOAPAction == "" {
		p.t.Fatalf("%s received %s, Content-Type %q, SOAPAction %q", p.entity, c.Method, c.ContentType, c.SOAPAction)
	}
	m, err := saml.ParseSOAP([]byte(c.Body))
	if err != nil {
		p.t.Fatalf("not a SOAP envelope: %v\n%s", err, c.Body)
	}
	if err := m.VerifySignature(e.idpCert()); err != nil {
		p.t.Fatalf("LogoutRequest signature: %v", err)
	}
	r, err := m.LogoutRequest()
	if err != nil {
		p.t.Fatal(err)
	}
	if r.Issuer != e.ts.URL || r.Destination != p.url() {
		p.t.Fatalf("LogoutRequest issuer %q destination %q", r.Issuer, r.Destination)
	}
	return r
}

// addSAMLSP registers an SP with an email NameID; change sets the rest.
func (e *env) addSAMLSP(entity string, change func(sp *store.ServiceProvider)) {
	e.t.Helper()
	sp := &store.ServiceProvider{EntityID: entity, ACSURLs: []string{"http://acs.test/" + url.PathEscape(entity)},
		NameIDFormat: saml.NameIDEmail, MFA: store.MFAOptional}
	if change != nil {
		change(sp)
	}
	if err := e.srv.store.PutSP(sp, "", true); err != nil {
		e.t.Fatal(err)
	}
}

// addSOAPSP registers p as an SP with only a SOAP logout URL.
func (e *env) addSOAPSP(p *soapSP, change func(sp *store.ServiceProvider)) {
	e.addSAMLSP(p.entity, func(sp *store.ServiceProvider) {
		sp.Certificate, sp.SLOSOAPURL = p.certPEM, p.url()
		if change != nil {
			change(sp)
		}
	})
}

// samlSignIn signs alice in and sends an assertion to each SP in turn,
// returning her browser and the session's SessionIndex.
func (e *env) samlSignIn(entities ...string) (*browser, string) {
	e.t.Helper()
	b, _ := e.signIn("alice", "alice-pass")
	for _, ent := range entities {
		res, body := b.follow(b.get("/saml/idp-init?sp=" + url.QueryEscape(ent)))
		if res.StatusCode != 200 || !strings.Contains(body, "SAMLResponse") {
			e.t.Fatalf("sign-in at %s: %d", ent, res.StatusCode)
		}
	}
	idx := ""
	e.srv.sessions.each(func(_ string, x *Session) {
		if x.UserID == e.user("alice").ID && x.SAMLIndex != "" {
			idx = x.SAMLIndex
		}
	})
	return b, idx
}

// ---- identity provider to service provider ----

// Spec: saml / Logout at the identity provider with a SOAP provider
func TestSOAPLogoutAtIdP(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	p := newSOAPSP(t, "http://soap-a.test/metadata")
	e.addSOAPSP(p, nil)
	b, idx := e.samlSignIn(p.entity)
	res, body := b.signOut("/logout")
	if res.StatusCode != 200 || !listed(body, "Signed out", p.entity) {
		t.Fatalf("final page %d (%s):\n%s", res.StatusCode, res.Header.Get("Location"), body)
	}
	r := p.request(e)
	if r.NameID.Value != "alice@x.test" || len(r.SessionIndexes) != 1 || r.SessionIndexes[0] != idx {
		t.Fatalf("LogoutRequest %+v, want SessionIndex %s", r, idx)
	}
	if b.holdsSession() {
		t.Fatal("session still exists")
	}
}

// Spec: saml / Front-channel and SOAP providers in one logout
func TestSOAPAndFrontChannelInOneLogout(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	e.updateSP(spEntity, func(sp *store.ServiceProvider) { sp.SLOURL = "http://sp.test/slo" })
	p := newSOAPSP(t, "http://soap-b.test/metadata")
	e.addSOAPSP(p, nil)
	const c = "http://sp-c.test/metadata"
	e.addSAMLSP(c, func(sp *store.ServiceProvider) { sp.SLOURL = "http://sp-c.test/slo" })
	b, _ := e.samlSignIn(spEntity, p.entity, c)

	lr := `<samlp:LogoutRequest ` + samlNS + ` ID="_a1" Version="2.0" IssueInstant="2026-01-01T00:00:00Z"><saml:Issuer>` + spEntity +
		`</saml:Issuer><saml:NameID>alice@x.test</saml:NameID></samlp:LogoutRequest>`
	res, _ := b.get("/saml/slo?" + url.Values{"SAMLRequest": {deflateB64(lr)}, "RelayState": {"rs-a"}}.Encode())
	loc, _ := url.Parse(res.Header.Get("Location"))
	if res.StatusCode != http.StatusSeeOther || loc.Host != "sp-c.test" {
		t.Fatalf("browser sent to %d %s, want sp-c.test", res.StatusCode, loc)
	}
	// B was told directly, before the browser went on to C.
	if r := p.request(e); r.NameID.Value != "alice@x.test" {
		t.Fatalf("B's LogoutRequest %+v", r)
	}
	data, _ := saml.DecodeRedirect(loc.Query().Get("SAMLRequest"))
	creq, err := saml.ParseLogoutRequest(data)
	if err != nil {
		t.Fatal(err)
	}
	answer := saml.BuildLogoutResponse(c, e.ts.URL+"/saml/slo", creq.ID, saml.StatusSuccess, "", time.Now()).Canonical()
	res, _ = b.get("/saml/slo?" + url.Values{"SAMLResponse": {deflateB64(answer)}, "RelayState": {loc.Query().Get("RelayState")}}.Encode())
	loc, _ = url.Parse(res.Header.Get("Location"))
	data, _ = saml.DecodeRedirect(loc.Query().Get("SAMLResponse"))
	final, err := saml.ParseLogoutResponse(data)
	if err != nil || loc.Host != "sp.test" || final.InResponseTo != "_a1" || final.Status.Code.Value != saml.StatusSuccess ||
		final.Status.Code.Second != "" || loc.Query().Get("RelayState") != "rs-a" {
		t.Fatalf("answer to A: %s %+v %v", loc, final, err)
	}
	if len(p.received()) != 1 {
		t.Fatal("B called more than once")
	}
}

// Spec: saml / SOAP provider unreachable
func TestSOAPProviderUnreachable(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	closed := httptest.NewServer(http.NotFoundHandler())
	closed.Close()
	const entity = "http://soap-down.test/metadata"
	e.addSAMLSP(entity, func(sp *store.ServiceProvider) { sp.SLOSOAPURL = closed.URL + "/slo/soap" })
	b, _ := e.samlSignIn(entity)
	res, body := b.signOut("/logout")
	if res.StatusCode != 200 || !listed(body, "Not confirmed", entity) {
		t.Fatalf("final page %d:\n%s", res.StatusCode, body)
	}
	if b.holdsSession() {
		t.Fatal("session still exists")
	}
}

// soapOutcome signs alice in at one SOAP SP set up by change and reply,
// logs out at the IdP and reports whether the final page lists the SP as
// signed out.
func soapOutcome(t *testing.T, change func(sp *store.ServiceProvider), reply func(p *soapSP, req *saml.LogoutRequest, w http.ResponseWriter)) bool {
	t.Helper()
	e := newEnv(t)
	p := newSOAPSP(t, "http://soap-x.test/metadata")
	p.set(func(p *soapSP) { p.reply = reply })
	e.addSOAPSP(p, change)
	b, _ := e.samlSignIn(p.entity)
	res, body := b.signOut("/logout")
	ok, failed := listed(body, "Signed out", p.entity), listed(body, "Not confirmed", p.entity)
	if res.StatusCode != 200 || ok == failed {
		t.Fatalf("final page %d:\n%s", res.StatusCode, body)
	}
	if b.holdsSession() {
		t.Fatal("session still exists")
	}
	p.request(e)
	return ok
}

// Spec: saml / Signed and unsigned answers
func TestSOAPAnswersAccepted(t *testing.T) {
	t.Parallel()
	unsigned := func(p *soapSP, req *saml.LogoutRequest, w http.ResponseWriter) {
		p.write(w, p.answer(req.ID, p.entity, saml.StatusSuccess, nil))
	}
	if !soapOutcome(t, nil, unsigned) {
		t.Fatal("unsigned Success not accepted")
	}
	if !soapOutcome(t, nil, nil) {
		t.Fatal("signed Success not accepted")
	}
	if !soapOutcome(t, func(sp *store.ServiceProvider) { sp.RequireSignedRequests = true }, nil) {
		t.Fatal("signed Success not accepted from a provider that requires signatures")
	}
	// Both in one logout: each is listed as signed out.
	e := newEnv(t)
	p1, p2 := newSOAPSP(t, "http://soap-u.test/metadata"), newSOAPSP(t, "http://soap-s.test/metadata")
	p1.set(func(p *soapSP) { p.reply = unsigned })
	e.addSOAPSP(p1, nil)
	e.addSOAPSP(p2, nil)
	b, _ := e.samlSignIn(p1.entity, p2.entity)
	_, body := b.signOut("/logout")
	if !listed(body, "Signed out", p1.entity) || !listed(body, "Signed out", p2.entity) {
		t.Fatalf("final page:\n%s", body)
	}
}

// Spec: saml / Wrong key, unsigned when required, or wrong InResponseTo
func TestSOAPAnswersRefused(t *testing.T) {
	t.Parallel()
	other, _ := spKeyPair(t)
	for name, tc := range map[string]struct {
		change func(sp *store.ServiceProvider)
		reply  func(p *soapSP, req *saml.LogoutRequest, w http.ResponseWriter)
	}{
		"wrong key": {nil, func(p *soapSP, req *saml.LogoutRequest, w http.ResponseWriter) {
			p.write(w, p.answer(req.ID, p.entity, saml.StatusSuccess, other))
		}},
		"unsigned when required": {func(sp *store.ServiceProvider) { sp.RequireSignedRequests = true },
			func(p *soapSP, req *saml.LogoutRequest, w http.ResponseWriter) {
				p.write(w, p.answer(req.ID, p.entity, saml.StatusSuccess, nil))
			}},
		"wrong InResponseTo": {nil, func(p *soapSP, req *saml.LogoutRequest, w http.ResponseWriter) {
			p.write(w, p.answer("_another-request", p.entity, saml.StatusSuccess, p.key))
		}},
		"wrong issuer": {nil, func(p *soapSP, req *saml.LogoutRequest, w http.ResponseWriter) {
			p.write(w, p.answer(req.ID, "http://evil.test", saml.StatusSuccess, p.key))
		}},
		"failure status": {nil, func(p *soapSP, req *saml.LogoutRequest, w http.ResponseWriter) {
			p.write(w, p.answer(req.ID, p.entity, saml.StatusResponder, p.key))
		}},
	} {
		t.Run(name, func(t *testing.T) {
			if soapOutcome(t, tc.change, tc.reply) {
				t.Fatal("counted as signed out")
			}
		})
	}
}

// Spec: saml / SOAP Fault or HTTP error
func TestSOAPAnswersBroken(t *testing.T) {
	t.Parallel()
	for name, reply := range map[string]func(p *soapSP, req *saml.LogoutRequest, w http.ResponseWriter){
		"fault": func(p *soapSP, req *saml.LogoutRequest, w http.ResponseWriter) {
			w.WriteHeader(http.StatusInternalServerError)
			p.write(w, saml.SOAPFault("Server", "no"))
		},
		"fault with 200": func(p *soapSP, req *saml.LogoutRequest, w http.ResponseWriter) {
			p.write(w, saml.SOAPFault("Server", "no"))
		},
		"500 with a valid answer": func(p *soapSP, req *saml.LogoutRequest, w http.ResponseWriter) {
			w.WriteHeader(http.StatusInternalServerError)
			p.write(w, p.answer(req.ID, p.entity, saml.StatusSuccess, p.key))
		},
		"not an envelope": func(p *soapSP, req *saml.LogoutRequest, w http.ResponseWriter) {
			n := saml.BuildLogoutResponse(p.entity, "", req.ID, saml.StatusSuccess, "", time.Now())
			saml.Sign(n, p.key, p.certDER)
			p.write(w, n.Canonical())
		},
		"not XML": func(p *soapSP, req *saml.LogoutRequest, w http.ResponseWriter) { io.WriteString(w, "OK") },
	} {
		t.Run(name, func(t *testing.T) {
			if soapOutcome(t, nil, reply) {
				t.Fatal("counted as signed out")
			}
		})
	}
}

// Spec: saml / Redirect not followed
func TestSOAPRedirectNotFollowed(t *testing.T) {
	t.Parallel()
	second := newSOAPSP(t, "http://second.test/metadata")
	if soapOutcome(t, nil, func(p *soapSP, req *saml.LogoutRequest, w http.ResponseWriter) {
		w.Header().Set("Location", second.url())
		w.WriteHeader(http.StatusFound)
	}) {
		t.Fatal("redirect counted as signed out")
	}
	if n := len(second.received()); n != 0 {
		t.Fatalf("redirect followed: second server got %d requests", n)
	}
}

// Spec: saml / Slow or oversized answer
func TestSOAPSlowOrOversizedAnswer(t *testing.T) {
	// Not parallel: asserts wall-clock bounds that CPU load from parallel tests could break.
	if defaultSOAPTimeout != 5*time.Second || maxSOAPAnswer != 1<<20 {
		t.Fatalf("limits %v %d", defaultSOAPTimeout, maxSOAPAnswer)
	}
	t.Run("slow", func(t *testing.T) {
		e := newEnv(t)
		if got := time.Duration(e.srv.soapTimeout.Load()); got != defaultSOAPTimeout {
			t.Fatalf("timeout %v", got)
		}
		e.srv.soapTimeout.Store(int64(200 * time.Millisecond))
		p := newSOAPSP(t, "http://slow.test/metadata")
		p.set(func(p *soapSP) {
			p.reply = func(p *soapSP, req *saml.LogoutRequest, w http.ResponseWriter) {
				select {
				case <-time.After(3 * time.Second):
				case <-p.done:
				}
				p.write(w, p.answer(req.ID, p.entity, saml.StatusSuccess, p.key))
			}
		})
		e.addSOAPSP(p, nil)
		b, _ := e.samlSignIn(p.entity)
		start := time.Now()
		res, body := b.signOut("/logout")
		if took := time.Since(start); took > 2*time.Second {
			t.Fatalf("logout took %v with a 200ms timeout", took)
		}
		if res.StatusCode != 200 || !listed(body, "Not confirmed", p.entity) || b.holdsSession() {
			t.Fatalf("final page %d:\n%s", res.StatusCode, body)
		}
	})
	t.Run("oversized", func(t *testing.T) {
		// A valid, signed answer padded past 1 MiB with whitespace.
		if soapOutcome(t, nil, func(p *soapSP, req *saml.LogoutRequest, w http.ResponseWriter) {
			env := p.answer(req.ID, p.entity, saml.StatusSuccess, p.key)
			p.write(w, strings.Replace(env, "</soap-env:Body>", strings.Repeat(" ", maxSOAPAnswer)+"</soap-env:Body>", 1))
		}) {
			t.Fatal("answer over 1 MiB counted as signed out")
		}
	})
}

// revokeAlice has the admin revoke alice's session.
func (e *env) revokeAlice() *http.Response {
	e.t.Helper()
	h := ""
	e.srv.sessions.each(func(_ string, x *Session) {
		if x.UserID == e.user("alice").ID {
			h = x.Handle
		}
	})
	a, csrf := e.signIn("admin", "admin-pass")
	res, _ := a.post("/admin/sessions/"+h+"/revoke", url.Values{"csrf": {csrf}})
	return res
}

// Spec: saml / Revocation reaches a SOAP provider
func TestSOAPRevocation(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	front := newSOAPSP(t, "http://front.test/metadata") // records anything sent to its front-channel URL
	e.addSAMLSP(front.entity, func(sp *store.ServiceProvider) { sp.SLOURL = front.ts.URL + "/slo" })
	p := newSOAPSP(t, "http://soap-r.test/metadata")
	e.addSOAPSP(p, nil)
	b, idx := e.samlSignIn(front.entity, p.entity)
	wantRedirect(t, "revoke", e.revokeAlice(), "/admin/sessions?msg=revoked")
	if b.holdsSession() {
		t.Fatal("session still exists")
	}
	if r := p.request(e); r.NameID.Value != "alice@x.test" || len(r.SessionIndexes) != 1 || r.SessionIndexes[0] != idx {
		t.Fatalf("LogoutRequest %+v", r)
	}
	if n := len(front.received()); n != 0 {
		t.Fatalf("front-channel provider contacted %d times", n)
	}
}

// Spec: saml / Revocation with an unreachable provider
func TestSOAPRevocationUnreachable(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	closed := httptest.NewServer(http.NotFoundHandler())
	closed.Close()
	const entity = "http://soap-down.test/metadata"
	e.addSAMLSP(entity, func(sp *store.ServiceProvider) { sp.SLOSOAPURL = closed.URL + "/slo/soap" })
	b, _ := e.samlSignIn(entity)
	wantRedirect(t, "revoke", e.revokeAlice(), "/admin/sessions?msg=revoked")
	if b.holdsSession() {
		t.Fatal("session still exists")
	}
}

// ---- service provider to identity provider ----

// soapKey registers a fresh certificate for spEntity, which does not
// require signed requests, and returns its key and certificate (DER), for
// the signed SOAP LogoutRequests every SOAP logout needs.
func (e *env) soapKey() (*rsa.PrivateKey, []byte) {
	e.t.Helper()
	key, certPEM := spKeyPair(e.t)
	blk, _ := pem.Decode([]byte(certPEM))
	e.updateSP(spEntity, func(sp *store.ServiceProvider) { sp.Certificate = certPEM })
	return key, blk.Bytes
}

// spSOAPRequest is a SOAP envelope with a LogoutRequest from issuer, signed
// with key unless key is nil (certDER is put in KeyInfo).
func spSOAPRequest(t *testing.T, issuer, nameID, sessionIndex string, key *rsa.PrivateKey, certDER []byte) (envelope, id string) {
	t.Helper()
	n := saml.BuildLogoutRequest(issuer, "", nameID, saml.NameIDEmail, sessionIndex, time.Now())
	if key != nil {
		if err := saml.Sign(n, key, certDER); err != nil {
			t.Fatal(err)
		}
	}
	return saml.SOAPEnvelope(n), n.Attr("ID")
}

type soapAnswer struct {
	status      int
	contentType string
	body        string
	resp        *saml.LogoutResponse // set when the body is a LogoutResponse
	fault       string               // the fault code, when it is a Fault
}

// postSOAP POSTs body to /saml/slo/soap, with b's cookies when b is not nil,
// and checks that a LogoutResponse in the answer is signed by the IdP.
func (e *env) postSOAP(b *browser, body string) soapAnswer {
	e.t.Helper()
	return e.postSOAPTo("/saml/slo/soap", b, body)
}

// postSOAPTo is postSOAP at path.
func (e *env) postSOAPTo(path string, b *browser, body string) soapAnswer {
	e.t.Helper()
	c := &http.Client{}
	if b != nil {
		c = b.c
	}
	req, _ := http.NewRequest(http.MethodPost, e.ts.URL+path, strings.NewReader(body))
	req.Header.Set("Content-Type", "text/xml; charset=utf-8")
	req.Header.Set("SOAPAction", soapAction)
	res, err := c.Do(req)
	if err != nil {
		e.t.Fatal(err)
	}
	defer res.Body.Close()
	data, _ := io.ReadAll(res.Body)
	a := soapAnswer{status: res.StatusCode, contentType: res.Header.Get("Content-Type"), body: string(data)}
	m, err := saml.ParseSOAP(data)
	if err != nil {
		return a
	}
	if code, _ := m.Fault(); code != "" {
		a.fault = code
		return a
	}
	if err := m.VerifySignature(e.idpCert()); err != nil {
		e.t.Fatalf("LogoutResponse signature: %v\n%s", err, data)
	}
	if a.resp, err = m.LogoutResponse(); err != nil {
		e.t.Fatalf("answer: %v\n%s", err, data)
	}
	return a
}

// wantSOAPSuccess checks a 200 text/xml signed Success to request id.
func wantSOAPSuccess(t *testing.T, what string, a soapAnswer, id string, partial bool) {
	t.Helper()
	if a.status != 200 || !strings.HasPrefix(a.contentType, "text/xml") || a.resp == nil {
		t.Fatalf("%s: %d %q\n%s", what, a.status, a.contentType, a.body)
	}
	r := a.resp
	if r.InResponseTo != id || r.Status.Code.Value != saml.StatusSuccess || (r.Status.Code.Second == saml.StatusPartialLogout) != partial {
		t.Fatalf("%s: LogoutResponse %+v (want PartialLogout %v)", what, r, partial)
	}
}

// Spec: saml / Session ended over SOAP
func TestSOAPSessionEnded(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	key, der := e.soapKey()
	b, idx := e.samlSignIn(spEntity)
	env, id := spSOAPRequest(t, spEntity, "alice@x.test", idx, key, der)
	a := e.postSOAP(nil, env)
	wantSOAPSuccess(t, "SOAP logout", a, id, false)
	if a.resp.Issuer != e.ts.URL {
		t.Fatalf("issuer %q", a.resp.Issuer)
	}
	if b.holdsSession() {
		t.Fatal("session still exists")
	}
}

// Spec: saml / No matching session over SOAP
func TestSOAPNoMatchingSession(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	key, der := e.soapKey()
	env, id := spSOAPRequest(t, spEntity, "nobody@x.test", "_no-such-index", key, der)
	wantSOAPSuccess(t, "no session", e.postSOAP(nil, env), id, false)
}

// Spec: saml / Other method on the SOAP endpoint
func TestSOAPOtherMethod(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	for _, m := range []string{http.MethodGet, http.MethodPut, http.MethodDelete} {
		req, _ := http.NewRequest(m, e.ts.URL+"/saml/slo/soap", nil)
		res, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		res.Body.Close()
		if res.StatusCode != http.StatusMethodNotAllowed {
			t.Fatalf("%s: %d", m, res.StatusCode)
		}
	}
}

// Spec: saml / Without a SessionIndex
func TestSOAPWithoutSessionIndex(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	key, der := e.soapKey()
	b1, _ := e.samlSignIn(spEntity)
	b2, _ := e.samlSignIn(spEntity)
	bob := e.browser() // another user, also at the SP
	if !b1.holdsSession() || !b2.holdsSession() {
		t.Fatal("setup")
	}
	env, id := spSOAPRequest(t, spEntity, "alice@x.test", "", key, der)
	wantSOAPSuccess(t, "no SessionIndex", e.postSOAP(bob, env), id, false)
	if b1.holdsSession() || b2.holdsSession() {
		t.Fatalf("sessions left: %v %v", b1.holdsSession(), b2.holdsSession())
	}
}

// Spec: saml / Wrong NameID or SessionIndex over SOAP
func TestSOAPWrongNameIDOrSessionIndex(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	key, der := e.soapKey()
	const other = "http://persistent.test/metadata"
	e.addSAMLSP(other, func(sp *store.ServiceProvider) { sp.NameIDFormat = saml.NameIDPersistent })
	b, idx := e.samlSignIn(spEntity, other)
	otherNameID := ""
	e.srv.sessions.each(func(_ string, x *Session) {
		for _, p := range x.SAMLParts {
			if p.EntityID == other {
				otherNameID = p.NameID
			}
		}
	})
	if otherNameID == "" || otherNameID == "alice@x.test" {
		t.Fatalf("setup: NameID at the other provider %q", otherNameID)
	}
	for what, req := range map[string][2]string{
		"right SessionIndex, another NameID":            {"bob@x.test", idx},
		"another provider's NameID, no SessionIndex":    {otherNameID, ""},
		"another provider's NameID, right SessionIndex": {otherNameID, idx},
		"right NameID, another SessionIndex":            {"alice@x.test", "_other"},
	} {
		env, id := spSOAPRequest(t, spEntity, req[0], req[1], key, der)
		wantSOAPSuccess(t, what, e.postSOAP(nil, env), id, false)
		if !b.holdsSession() {
			t.Fatalf("%s: session ended", what)
		}
	}
}

// Spec: saml / Cookie ignored
func TestSOAPCookieIgnored(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	key, der := e.soapKey()
	b, _ := e.samlSignIn(spEntity)
	env, id := spSOAPRequest(t, spEntity, "someone-else@x.test", "", key, der)
	wantSOAPSuccess(t, "with the user's cookie", e.postSOAP(b, env), id, false)
	if !b.holdsSession() {
		t.Fatal("session ended by a request naming another NameID")
	}
}

// signedSOAPEnv makes spEntity require signed requests with a fresh key
// pair and signs alice in there; it returns her browser, the key and
// certificate (DER) and her SessionIndex.
func signedSOAPEnv(t *testing.T) (e *env, b *browser, key *rsa.PrivateKey, certDER []byte, idx string) {
	t.Helper()
	e = newEnv(t)
	key, certPEM := spKeyPair(t)
	blk, _ := pem.Decode([]byte(certPEM))
	e.updateSP(spEntity, func(sp *store.ServiceProvider) { sp.Certificate, sp.RequireSignedRequests = certPEM, true })
	b, idx = e.samlSignIn(spEntity)
	return e, b, key, blk.Bytes, idx
}

func wantRequestDenied(t *testing.T, what string, a soapAnswer, id string) {
	t.Helper()
	if a.status != 200 || a.resp == nil || a.resp.InResponseTo != id || a.resp.Status.Code.Value != saml.StatusRequester ||
		a.resp.Status.Code.Second != saml.StatusRequestDenied {
		t.Fatalf("%s: %d %+v\n%s", what, a.status, a.resp, a.body)
	}
}

// Spec: saml / Signed SOAP request when required
func TestSOAPSignedRequestRequired(t *testing.T) {
	t.Parallel()
	e, b, key, der, idx := signedSOAPEnv(t)
	env, id := spSOAPRequest(t, spEntity, "alice@x.test", idx, key, der)
	wantSOAPSuccess(t, "signed", e.postSOAP(nil, env), id, false)
	if b.holdsSession() {
		t.Fatal("session still exists")
	}
}

// Spec: saml / Unsigned SOAP request when required
func TestSOAPUnsignedRequestRequired(t *testing.T) {
	t.Parallel()
	e, b, _, _, idx := signedSOAPEnv(t)
	env, id := spSOAPRequest(t, spEntity, "alice@x.test", idx, nil, nil)
	wantRequestDenied(t, "unsigned", e.postSOAP(nil, env), id)
	if !b.holdsSession() {
		t.Fatal("session ended by a refused request")
	}
}

// Spec: saml / SOAP request signed by another key
func TestSOAPRequestOtherKey(t *testing.T) {
	t.Parallel()
	e, b, _, _, idx := signedSOAPEnv(t)
	otherKey, otherPEM := spKeyPair(t)
	blk, _ := pem.Decode([]byte(otherPEM))
	env, id := spSOAPRequest(t, spEntity, "alice@x.test", idx, otherKey, blk.Bytes) // its certificate in KeyInfo
	if !strings.Contains(env, "<ds:X509Certificate>") {
		t.Fatal("setup: no KeyInfo")
	}
	wantRequestDenied(t, "other key", e.postSOAP(nil, env), id)
	if !b.holdsSession() {
		t.Fatal("session ended by a refused request")
	}
	// Also when signatures are not required: a signature that is there
	// must verify.
	e.updateSP(spEntity, func(sp *store.ServiceProvider) { sp.RequireSignedRequests = false })
	env, id = spSOAPRequest(t, spEntity, "alice@x.test", idx, otherKey, blk.Bytes)
	wantRequestDenied(t, "other key, signatures optional", e.postSOAP(nil, env), id)
	if !b.holdsSession() {
		t.Fatal("session ended by a refused request")
	}
}

// bobSignIn signs bob (TOTP) in at spEntity.
func (e *env) bobSignIn() *browser {
	e.t.Helper()
	b := e.browser()
	_, body := b.follow(b.get("/login"))
	_, body = b.follow(b.password(body, "bob", "bob-pass"))
	b.follow(b.post("/login/totp", url.Values{"flow": {match(e.t, reFlow, body)}, "code": {bobCode()}}))
	if res, _ := b.follow(b.get("/saml/idp-init?sp=" + url.QueryEscape(spEntity))); res.StatusCode != 200 || !b.holdsSession() {
		e.t.Fatal("setup: bob not signed in")
	}
	return b
}

// Spec: saml / Signature wrapping in a SOAP envelope
func TestSOAPSignatureWrappingEndToEnd(t *testing.T) {
	t.Parallel()
	e, alice, key, der, idx := signedSOAPEnv(t)
	bob := e.bobSignIn()
	signed := saml.BuildLogoutRequest(spEntity, "", "alice@x.test", saml.NameIDEmail, idx, time.Now())
	if err := saml.Sign(signed, key, der); err != nil {
		t.Fatal(err)
	}
	forged := saml.BuildLogoutRequest(spEntity, "", "bob@x.test", saml.NameIDEmail, "", time.Now())
	for i, a := range forged.Attrs {
		if a.Name == "ID" {
			forged.Attrs[i].Value = signed.Attr("ID")
		}
	}
	env := `<soap-env:Envelope xmlns:soap-env="` + saml.NSSOAP11 + `"><soap-env:Header>` + signed.Canonical() +
		`</soap-env:Header><soap-env:Body>` + forged.Canonical() + `</soap-env:Body></soap-env:Envelope>`
	a := e.postSOAP(nil, env)
	if a.status == 200 && a.resp != nil && a.resp.Status.Code.Value == saml.StatusSuccess {
		t.Fatalf("wrapped request accepted:\n%s", a.body)
	}
	if !alice.holdsSession() || !bob.holdsSession() {
		t.Fatalf("sessions after a wrapped request: alice %v, bob %v", alice.holdsSession(), bob.holdsSession())
	}
}

// Spec: saml / Not a SOAP envelope
// Spec: saml / DTD in a SOAP message
// Spec: saml / Unknown issuer over SOAP
// Spec: saml / Header that must be understood
func TestSOAPFaults(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	b, idx := e.samlSignIn(spEntity)
	lr := saml.BuildLogoutRequest(spEntity, "", "alice@x.test", saml.NameIDEmail, idx, time.Now()).Canonical()
	wrap := func(header, body string) string {
		h := ""
		if header != "" {
			h = `<soap-env:Header>` + header + `</soap-env:Header>`
		}
		return `<soap-env:Envelope xmlns:soap-env="` + saml.NSSOAP11 + `">` + h + `<soap-env:Body>` + body + `</soap-env:Body></soap-env:Envelope>`
	}
	for _, tc := range []struct{ name, body, code, want string }{
		{"bare LogoutRequest", lr, "Client", "SOAP 1.1 Envelope"},
		{"AuthnRequest in the Body", wrap("", authnRequest("_a", "", "")), "Client", "LogoutRequest"},
		{"not XML", "hello", "Client", "Send a SOAP 1.1 Envelope"},
		{"empty Body", wrap("", ""), "Client", "exactly one element"},
		{"two elements in the Body", wrap("", lr+saml.BuildLogoutRequest(spEntity, "", "alice@x.test", saml.NameIDEmail, idx, time.Now()).Canonical()), "Client", "exactly one element"},
		{"DTD", `<!DOCTYPE x [<!ENTITY e "alice@x.test">]>` + wrap("", lr), "Client", "DTD"},
		{"unknown issuer", wrap("", strings.Replace(lr, spEntity, "http://unknown.test", 1)), "Client", "Unknown service provider"},
		{"mustUnderstand", wrap(`<x:Sec xmlns:x="urn:x" soap-env:mustUnderstand="1"/>`, lr), "MustUnderstand", "mustUnderstand"},
	} {
		a := e.postSOAP(nil, tc.body)
		if a.status != 500 || !strings.HasPrefix(a.contentType, "text/xml") || a.fault != tc.code || !strings.Contains(a.body, tc.want) {
			t.Errorf("%s: %d %q fault %q\n%s", tc.name, a.status, a.contentType, a.fault, a.body)
		}
		if !b.holdsSession() {
			t.Fatalf("%s: session ended", tc.name)
		}
	}
}

// ---- encrypted NameIDs over SOAP (saml-encrypted-identifiers) ----

// A provider with "encrypt NameID" gets its SOAP LogoutRequest with an
// EncryptedID, as on the front channel.
func TestSOAPLogoutRequestEncryptedNameID(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	p := newSOAPSP(t, "http://soap-enc.test/metadata")
	e.addSOAPSP(p, func(sp *store.ServiceProvider) { sp.EncryptNameID = true })
	b, _ := e.samlSignIn(p.entity)
	if _, body := b.signOut("/logout"); !listed(body, "Signed out", p.entity) {
		t.Fatalf("final page:\n%s", body)
	}
	p.request(e) // signed, and a valid LogoutRequest
	lr := between(p.received()[0].Body, "<samlp:LogoutRequest", "</samlp:LogoutRequest>")
	ids := reEncIDEl.FindAllString(lr, -1)
	if len(ids) != 1 || strings.Contains(lr, "<saml:NameID") || strings.Contains(lr, "alice@x.test") {
		t.Fatalf("want one EncryptedID and no NameID: %s", lr)
	}
	if got := decryptEl(t, ids[0], p.key); !strings.Contains(got, ">alice@x.test<") {
		t.Fatalf("EncryptedID decrypts to %q", got)
	}
}

// A SOAP LogoutRequest may name the user with an EncryptedID encrypted to
// the IdP's certificate; one that can't be decrypted gets a Fault.
func TestSOAPEncryptedNameIDAccepted(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	key, der := e.soapKey()
	b, idx := e.samlSignIn(spEntity)
	// A signed request whose NameID is encrypted to cert.
	signedTo := func(cert *x509.Certificate) (string, string) {
		n := saml.BuildLogoutRequest(spEntity, "", "alice@x.test", saml.NameIDEmail, idx, time.Now())
		if err := saml.EncryptNameID(n, saml.Encryption{Cert: cert, Method: saml.EncAES128CBC, KeyTransport: saml.KeyRSAOAEPMGF1P}); err != nil {
			t.Fatal(err)
		}
		if err := saml.Sign(n, key, der); err != nil {
			t.Fatal(err)
		}
		return saml.SOAPEnvelope(n), n.Attr("ID")
	}
	_, otherPEM := spKeyPair(t)
	otherCert, _ := saml.ParseCertificate(otherPEM)
	bad, _ := signedTo(otherCert)
	a := e.postSOAP(nil, bad)
	if a.status != 500 || a.fault != "Client" || !strings.Contains(a.body, "could not decrypt") {
		t.Fatalf("encrypted to another key: %d %q\n%s", a.status, a.fault, a.body)
	}
	if !b.holdsSession() {
		t.Fatal("session ended by an undecryptable request")
	}
	good, id := signedTo(e.idpCert())
	wantSOAPSuccess(t, "EncryptedID", e.postSOAP(nil, good), id, false)
	if b.holdsSession() {
		t.Fatal("session still exists")
	}
}

// ---- propagation from a SOAP-initiated logout ----

// Spec: saml / Other SOAP provider confirms
func TestSOAPInitiatedOtherSOAPProvider(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	pa, pb := newSOAPSP(t, "http://soap-ia.test/metadata"), newSOAPSP(t, "http://soap-ib.test/metadata")
	e.addSOAPSP(pa, nil)
	e.addSOAPSP(pb, nil)
	b, idx := e.samlSignIn(pa.entity, pb.entity)
	env, id := spSOAPRequest(t, pa.entity, "alice@x.test", idx, pa.key, pa.certDER)
	wantSOAPSuccess(t, "A's answer", e.postSOAP(nil, env), id, false)
	if r := pb.request(e); r.NameID.Value != "alice@x.test" || r.SessionIndexes[0] != idx {
		t.Fatalf("B's LogoutRequest %+v", r)
	}
	if n := len(pa.received()); n != 0 {
		t.Fatalf("the initiator was called back %d times", n)
	}
	if b.holdsSession() {
		t.Fatal("session still exists")
	}
	// B does not confirm: PartialLogout.
	pb.set(func(p *soapSP) {
		p.calls = nil
		p.reply = func(p *soapSP, req *saml.LogoutRequest, w http.ResponseWriter) { w.WriteHeader(500) }
	})
	_, idx = e.samlSignIn(pa.entity, pb.entity)
	env, id = spSOAPRequest(t, pa.entity, "alice@x.test", idx, pa.key, pa.certDER)
	wantSOAPSuccess(t, "B fails", e.postSOAP(nil, env), id, true)
	pb.request(e)
}

// Spec: saml / Front-channel provider in a SOAP logout
func TestSOAPInitiatedFrontChannelProvider(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	pa := newSOAPSP(t, "http://soap-fa.test/metadata")
	e.addSOAPSP(pa, nil)
	front := newSOAPSP(t, "http://front-c.test/metadata") // records anything sent to its front-channel URL
	e.addSAMLSP(front.entity, func(sp *store.ServiceProvider) { sp.SLOURL = front.ts.URL + "/slo" })
	const none = "http://no-slo.test/metadata" // no logout URL at all: skipped, as on the front channel
	e.addSAMLSP(none, nil)
	b, idx := e.samlSignIn(pa.entity, front.entity)
	env, id := spSOAPRequest(t, pa.entity, "alice@x.test", idx, pa.key, pa.certDER)
	wantSOAPSuccess(t, "front-channel participant", e.postSOAP(nil, env), id, true)
	if b.holdsSession() {
		t.Fatal("session still exists")
	}
	if n := len(front.received()); n != 0 {
		t.Fatalf("front-channel provider contacted %d times", n)
	}
	_, idx = e.samlSignIn(pa.entity, none)
	env, id = spSOAPRequest(t, pa.entity, "alice@x.test", idx, pa.key, pa.certDER)
	wantSOAPSuccess(t, "participant without a logout URL", e.postSOAP(nil, env), id, false)
}

// A SOAP-initiated logout notifies OIDC clients by back-channel logout too,
// and one that does not confirm makes the answer PartialLogout.
func TestSOAPInitiatedBackchannel(t *testing.T) {
	t.Parallel()
	web := newBCLApp(t)
	e := bclEnv(t, web, nil)
	key, der := e.soapKey()
	idx := e.samlAndWeb()
	env, id := spSOAPRequest(t, spEntity, "alice@x.test", idx, key, der)
	wantSOAPSuccess(t, "client confirms", e.postSOAP(nil, env), id, false)
	web.token(t)
	web.set(func(a *bclApp) { a.status = 500; a.reqs = nil })
	idx = e.samlAndWeb()
	env, id = spSOAPRequest(t, spEntity, "alice@x.test", idx, key, der)
	wantSOAPSuccess(t, "client does not confirm", e.postSOAP(nil, env), id, true)
}

// ---- independent cross-check ----

// Spec: saml / Sent messages verified independently
// The SOAP LogoutRequest the IdP sends and the SOAP LogoutResponse it
// answers, with the IdP metadata, written for tools/crosscheck when
// SAML_SOAP_OUT is set (crosscheck.py verifies them with lxml and
// cryptography and checks that a changed NameID or status fails).
func TestSOAPCrossCheckArtifacts(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	p := newSOAPSP(t, "http://soap-cc.test/metadata")
	e.addSOAPSP(p, nil)
	b, _ := e.samlSignIn(p.entity)
	b.signOut("/logout")
	p.request(e) // verified here too
	request := p.received()[0].Body

	_, idx := e.samlSignIn(p.entity)
	env, id := spSOAPRequest(t, p.entity, "alice@x.test", idx, p.key, p.certDER)
	a := e.postSOAP(nil, env)
	wantSOAPSuccess(t, "SP-initiated", a, id, false)

	if dir := os.Getenv("SAML_SOAP_OUT"); dir != "" {
		_, md := e.browser().get("/saml/metadata")
		for name, data := range map[string]string{"metadata.xml": md, "request.xml": request, "response.xml": a.body} {
			if err := os.WriteFile(filepath.Join(dir, name), []byte(data), 0o644); err != nil {
				t.Fatal(err)
			}
		}
	}
}
