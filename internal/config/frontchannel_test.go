package config

import (
	"strings"
	"testing"
)

func fclClient(extra string) string {
	return `{` + minimalAdmin + `, "clients": [{"client_id": "web", "client_secret": "s", "redirect_uris": ["http://app.test/cb"]` + extra + `}]}`
}

// Spec: sessions-and-logout / Invalid URI (front-channel)
func TestFrontchannelLogoutURI(t *testing.T) {
	c, err := Load(writeConfig(t, fclClient(`, "frontchannel_logout_uri": "http://app.test/fcl?x=1", "frontchannel_logout_session_required": true`)))
	if err != nil {
		t.Fatal(err)
	}
	if cl := c.Clients[0]; cl.FrontchannelLogoutURI != "http://app.test/fcl?x=1" || !cl.FrontchannelLogoutSessionRequired {
		t.Fatalf("client: %+v", cl)
	}
	for _, good := range []string{"https://app.test/fcl", "http://localhost:8081/fcl", "http://127.0.0.1:3000/", "http://[::1]:3000/fcl", "https://A-b.example.COM"} {
		if !ValidFrontchannelLogoutURI(good) {
			t.Errorf("%s refused", good)
		}
	}
	bad := []string{
		"/fcl", "ftp://app.test/fcl", "http://app.test/fcl#x", "http://user:pw@app.test/fcl", "http://app.test;script-src/fcl",
		// Anything else that could end up in the content security policy
		// as more than one source expression.
		"http://app.test%3Bscript-src/fcl", "http://app.test,evil.test/fcl", "http://app'x.test/", `http://app"x.test/`,
		"http://app.test%20x/", "http://app.test:80;x/", "http://-app.test/", "http://app.test./", "http://[::1%25eth0]/",
		"http:app.test", "http://", "https:///fcl", "http://app.test/fcl#", "http://*.app.test/",
	}
	for _, b := range bad {
		if ValidFrontchannelLogoutURI(b) {
			t.Errorf("%s accepted", b)
		}
		_, err := Load(writeConfig(t, fclClient(`, "frontchannel_logout_uri": "`+strings.ReplaceAll(b, `"`, `\"`)+`"`)))
		if err == nil || !strings.Contains(err.Error(), "frontchannel_logout_uri") || !strings.Contains(err.Error(), `client "web"`) {
			t.Errorf("%s: error %v, want one naming the client and frontchannel_logout_uri", b, err)
		}
	}
}

// Spec: sessions-and-logout / Broken frame URLs
func TestFrontchannelFaultNames(t *testing.T) {
	for _, f := range []string{"frontchannel_wrong_iss", "frontchannel_wrong_sid"} {
		c, err := Load(writeConfig(t, `{`+minimalAdmin+`, "clients": [{"client_id": "web", "public": true, "fault": "`+f+`"}]}`))
		if err != nil || c.Clients[0].Fault != f {
			t.Errorf("fault %s: %v", f, err)
		}
	}
}

// Spec: sessions-and-logout / Unknown front-channel fault name
func TestFrontchannelUnknownFault(t *testing.T) {
	_, err := Load(writeConfig(t, `{`+minimalAdmin+`, "clients": [{"client_id": "web", "public": true, "fault": "frontchannel_bad"}]}`))
	if err == nil || !strings.Contains(err.Error(), `"frontchannel_bad"`) || !strings.Contains(err.Error(), "frontchannel_wrong_iss") ||
		!strings.Contains(err.Error(), "frontchannel_wrong_sid") {
		t.Fatalf("error %v, want one naming the fault and the accepted values", err)
	}
}
