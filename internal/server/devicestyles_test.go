package server

import (
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/mortenskou/idpify/internal/config"
)

// The device flow as each emulated provider answers it (openspec change
// provider-device-flows).

// deviceAt requests a device code for client id at path.
func (e *env) deviceAt(path, id, secret, scope string) map[string]any {
	e.t.Helper()
	st, out := e.tokenAt(path, url.Values{"client_id": {id}, "scope": {scope}}, id, secret)
	if st != 200 {
		e.t.Fatalf("device authorization at %s: %d %v", path, st, out)
	}
	return out
}

// pollAt polls path with the device code grant for client id.
func (e *env) pollAt(path, id, secret, deviceCode string) (int, map[string]any) {
	e.t.Helper()
	form := url.Values{"grant_type": {deviceGrantType}, "device_code": {deviceCode}}
	if secret == "" {
		form.Set("client_id", id)
		id = ""
	}
	return e.tokenAt(path, form, id, secret)
}

// denyDirect marks a device code denied without the browser.
func (e *env) denyDirect(deviceCode string) {
	e.t.Helper()
	e.setDevice(deviceCode, func(g *deviceGrant) { g.Status = deviceDenied })
}

func wantMembers(t *testing.T, what string, out map[string]any, has, lacks []string) {
	t.Helper()
	for _, m := range has {
		if out[m] == nil {
			t.Errorf("%s: no %s in %v", what, m, out)
		}
	}
	for _, m := range lacks {
		if _, ok := out[m]; ok {
			t.Errorf("%s: has %s: %v", what, m, out)
		}
	}
}

// wantDeviceError checks status, error and, when desc is set, the
// description.
func wantDeviceError(t *testing.T, what string, st int, out map[string]any, status int, code, desc string) {
	t.Helper()
	if st != status || out["error"] != code || desc != "" && out["error_description"] != desc {
		t.Errorf("%s: %d %v, want %d %s %q", what, st, out, status, code, desc)
	}
}

// wantDeviceAADSTS checks an Entra error body with the code.
func wantDeviceAADSTS(t *testing.T, what string, st int, out map[string]any, code string, aadsts int) {
	t.Helper()
	codes, _ := out["error_codes"].([]any)
	desc, _ := out["error_description"].(string)
	if st != 400 || out["error"] != code || len(codes) != 1 || codes[0] != float64(aadsts) || !strings.HasPrefix(desc, "AADSTS") {
		t.Errorf("%s: %d %v, want 400 %s AADSTS%d", what, st, out, code, aadsts)
	}
}

var deviceBase = []string{"device_code", "user_code", "expires_in", "interval"}

// Spec: emulation-profiles / Entra device code
func TestEntraDeviceCodeAnswer(t *testing.T) {
	t.Parallel()
	e := newEnvCfg(t, chain(withTenant, withDevice))
	out := e.deviceAt("/"+tenant+"/oauth2/v2.0/devicecode", "cli", "", "openid")
	wantMembers(t, "Entra", out, append(deviceBase, "verification_uri", "message"), []string{"verification_uri_complete", "verification_url"})
	msg, _ := out["message"].(string)
	if out["verification_uri"] != e.srv.cfg.Issuer+"/device" || !strings.Contains(msg, e.srv.cfg.Issuer+"/device") || !strings.Contains(msg, out["user_code"].(string)) {
		t.Errorf("Entra answer %v", out)
	}
}

// Spec: emulation-profiles / Okta and Auth0 device codes
func TestOktaAuth0DeviceCodeAnswers(t *testing.T) {
	t.Parallel()
	o := newOkta(t, oktaWith(""), withDevice)
	a := newAuth0(t, auth0Block, withDevice)
	for _, c := range []struct {
		e    *env
		path string
	}{{o, oktaDefault + "/v1/device/authorize"}, {a, "/oauth/device/code"}} {
		out := c.e.deviceAt(c.path, "cli", "", "openid")
		wantMembers(t, c.path, out, append(deviceBase, "verification_uri", "verification_uri_complete"), []string{"message", "verification_url"})
		if out["verification_uri_complete"] != out["verification_uri"].(string)+"?user_code="+url.QueryEscape(out["user_code"].(string)) {
			t.Errorf("%s: %v", c.path, out)
		}
	}
}

// Spec: emulation-profiles / Root path keeps every member
func TestDeviceRootKeepsMembers(t *testing.T) {
	t.Parallel()
	e := newEnvCfg(t, chain(withTenant, withDevice))
	wantMembers(t, "root", e.deviceAt("/device_authorization", "cli", "", "openid"),
		append(deviceBase, "verification_uri", "verification_uri_complete", "message"), []string{"verification_url"})
}

// Spec: emulation-profiles / Entra polling
func TestEntraDevicePolling(t *testing.T) {
	t.Parallel()
	e := newEnvCfg(t, chain(withTenant, withDevice))
	clk := e.clock()
	base := "/" + tenant + "/oauth2/v2.0/"
	dc := e.deviceAt(base+"devicecode", "cli", "", "openid")["device_code"].(string)
	st, out := e.pollAt(base+"token", "cli", "", dc)
	wantDeviceAADSTS(t, "pending", st, out, "authorization_pending", 70016)
	st, out = e.pollAt(base+"token", "cli", "", dc)
	wantDeviceAADSTS(t, "too fast", st, out, "authorization_pending", 70016)
	st, out = e.pollAt(base+"token", "cli", "", "no-such-code")
	wantDeviceAADSTS(t, "unknown code", st, out, "bad_verification_code", 70018)
	e.denyDirect(dc)
	clk.add(time.Minute)
	st, out = e.pollAt(base+"token", "cli", "", dc)
	wantDeviceAADSTS(t, "declined", st, out, "authorization_declined", 65004)
}

// Spec: emulation-profiles / Entra expiry
func TestEntraDeviceExpiry(t *testing.T) {
	t.Parallel()
	e := newEnvCfg(t, chain(withTenant, withDevice))
	clk := e.clock()
	base := "/" + tenant + "/oauth2/v2.0/"
	dc := e.deviceAt(base+"devicecode", "cli", "", "openid")["device_code"].(string)
	clk.add(e.srv.cfg.DeviceFlow.CodeLifetime.Duration + time.Second)
	st, out := e.pollAt(base+"token", "cli", "", dc)
	wantDeviceAADSTS(t, "expired", st, out, "expired_token", 70019)
}

// withTV adds the confidential client tv for Google's device flow.
func withTV(c *config.Config) {
	c.DeviceFlow.Enabled = true
	c.Clients = append(c.Clients, config.ClientSeed{ClientID: "tv", Name: "TV app", ClientSecret: "tv-secret"})
}

// Spec: emulation-profiles / Google polling
func TestGoogleDevicePolling(t *testing.T) {
	t.Parallel()
	e := newGoogle(t, googleBlock, withTV)
	clk := e.clock()
	dc := e.deviceAt("/device/code", "tv", "tv-secret", "openid")["device_code"].(string)
	st, out := e.pollAt("/token", "tv", "tv-secret", dc)
	wantDeviceError(t, "pending", st, out, 428, "authorization_pending", "Precondition Required")
	st, out = e.pollAt("/token", "tv", "tv-secret", dc)
	wantDeviceError(t, "too fast", st, out, 403, "slow_down", "Forbidden")
	e.denyDirect(dc)
	clk.add(time.Minute)
	st, out = e.pollAt("/token", "tv", "tv-secret", dc)
	wantDeviceError(t, "denied", st, out, 403, "access_denied", "Forbidden")
}

// Spec: emulation-profiles / Auth0 polling
func TestAuth0DevicePolling(t *testing.T) {
	t.Parallel()
	e := newAuth0(t, auth0Block, withDevice)
	clk := e.clock()
	dc := e.deviceAt("/oauth/device/code", "cli", "", "openid")["device_code"].(string)
	st, out := e.pollAt("/oauth/token", "cli", "", dc)
	wantDeviceError(t, "pending", st, out, 403, "authorization_pending", "User has yet to authorize device code.")
	st, out = e.pollAt("/oauth/token", "cli", "", dc)
	interval := int(e.srv.cfg.DeviceFlow.Interval.Duration.Seconds())
	wantDeviceError(t, "too fast", st, out, 429, "slow_down", "You are polling faster than the specified interval of "+itoa(int64(interval+5))+" seconds.")
	e.denyDirect(dc)
	clk.add(time.Minute)
	st, out = e.pollAt("/oauth/token", "cli", "", dc)
	wantDeviceError(t, "denied", st, out, 403, "access_denied", "User cancelled the confirmation prompt.")
	dc2 := e.deviceAt("/oauth/device/code", "cli", "", "openid")["device_code"].(string)
	clk.add(e.srv.cfg.DeviceFlow.CodeLifetime.Duration + time.Second)
	st, out = e.pollAt("/oauth/token", "cli", "", dc2)
	wantDeviceError(t, "expired", st, out, 403, "expired_token", "")
	st, out = e.pollAt("/oauth/token", "cli", "", dc2)
	wantDeviceError(t, "after expiry", st, out, 400, "invalid_grant", "")
}

// Spec: emulation-profiles / Okta polling and root paths
func TestOktaDevicePollingAndRoot(t *testing.T) {
	t.Parallel()
	o := newOkta(t, oktaWith(""), withDevice)
	dc := o.deviceAt(oktaDefault+"/v1/device/authorize", "cli", "", "openid")["device_code"].(string)
	st, out := o.pollAt(oktaDefault+"/v1/token", "cli", "", dc)
	wantDeviceError(t, "Okta pending", st, out, 400, "authorization_pending", "The device authorization is pending. Please try again later.")
	e := newEnvCfg(t, chain(withTenant, withDevice))
	dc = e.deviceAt("/device_authorization", "cli", "", "openid")["device_code"].(string)
	st, out = e.pollAt("/token", "cli", "", dc)
	wantDeviceError(t, "root pending", st, out, 400, "authorization_pending", "")
	if _, ok := out["error_codes"]; ok {
		t.Errorf("root answer in Entra's body: %v", out)
	}
}

// Spec: emulation-profiles / Google device flow
func TestGoogleDeviceFlow(t *testing.T) {
	t.Parallel()
	e := newGoogle(t, googleBlock, withTV)
	out := e.deviceAt("/device/code", "tv", "tv-secret", "openid email")
	wantMembers(t, "Google", out, append(deviceBase, "verification_url"), []string{"verification_uri", "verification_uri_complete", "message"})
	if out["verification_url"] != e.srv.cfg.Issuer+"/device" {
		t.Errorf("verification_url %v", out["verification_url"])
	}
	// alice approves at IdPify's /device pages.
	b, _ := e.signIn("alice", "alice-pass")
	res, _ := b.get("/device?user_code=" + url.QueryEscape(out["user_code"].(string)))
	if res.StatusCode != 200 {
		t.Fatalf("/device: %d", res.StatusCode)
	}
	e.approveDirect(out["device_code"].(string))
	st, tok := e.pollAt("/token", "tv", "tv-secret", out["device_code"].(string))
	if st != 200 || tok["access_token"] == nil || tok["id_token"] == nil || tok["refresh_token"] == nil {
		t.Fatalf("Google device token: %d %v", st, tok)
	}
}

// Spec: emulation-profiles / Google scopes and discovery
func TestGoogleDeviceScopesAndDiscovery(t *testing.T) {
	t.Parallel()
	e := newGoogle(t, googleBlock, withTV)
	st, out := e.tokenAt("/device/code", url.Values{"client_id": {"tv"}, "scope": {"openid https://www.googleapis.com/auth/calendar"}}, "tv", "tv-secret")
	wantDeviceError(t, "other scope", st, out, 400, "invalid_scope", "")
	if d := e.discovery("/.well-known/openid-configuration"); d["device_authorization_endpoint"] != e.srv.cfg.Issuer+"/device/code" {
		t.Errorf("discovery device_authorization_endpoint %v", d["device_authorization_endpoint"])
	}
	off := newGoogle(t, googleBlock, nil)
	if st, _ := off.tokenAt("/device/code", url.Values{"client_id": {"web"}, "scope": {"openid"}}, "", ""); st != 404 {
		t.Errorf("/device/code without the device flow: %d", st)
	}
	if d := off.discovery("/.well-known/openid-configuration"); d["device_authorization_endpoint"] != nil {
		t.Errorf("discovery without the device flow: %v", d["device_authorization_endpoint"])
	}
}
