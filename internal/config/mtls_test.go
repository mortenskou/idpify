package config

import (
	"strings"
	"testing"
)

// Mutual TLS settings (openspec change mtls-client-auth).

const mtlsKey = `{"keys":[{"kty":"EC","crv":"P-256","x":"f83OJ3D2xF1Bg8vub9tLe1gHMzV76e8Tus9uPHvRVEU","y":"x_FEzRu9m36HLN_tue659LNpXW6pCyStikYjKIWI5a0"}]}`

func TestClientCertificatesNeedTLS(t *testing.T) {
	t.Parallel()
	load := func(tls string) (*Config, error) {
		t.Helper()
		return Load(writeConfig(t, `{"tls": `+tls+`, `+minimalAdmin+`}`))
	}
	// Spec: operation / Client certificates without TLS
	_, err := load(`{"client_certificates": true}`)
	if err == nil || !strings.Contains(err.Error(), "tls.client_certificates") || !strings.Contains(err.Error(), "tls.self_signed") {
		t.Errorf("client certificates without TLS: %v", err)
	}
	// Spec: operation / CA file without client certificates
	_, err = load(`{"self_signed": true, "client_ca": "ca.pem"}`)
	if err == nil || !strings.Contains(err.Error(), "tls.client_ca") || !strings.Contains(err.Error(), "tls.client_certificates") {
		t.Errorf("CA without client certificates: %v", err)
	}
	c, err := load(`{"self_signed": true, "client_certificates": true, "client_ca": "ca.pem"}`)
	if err != nil || !c.TLS.ClientCertificates || c.TLS.ClientCA != "ca.pem" {
		t.Errorf("valid settings: %v", err)
	}
}

func TestClientMTLSSettings(t *testing.T) {
	t.Parallel()
	load := func(tls, client string) error {
		t.Helper()
		_, err := Load(writeConfig(t, `{"tls": `+tls+`, "clients": [`+client+`], `+minimalAdmin+`}`))
		return err
	}
	const on = `{"self_signed": true, "client_certificates": true, "client_ca": "ca.pem"}`
	// Valid clients.
	for _, cl := range []string{
		`{"client_id": "svc", "token_endpoint_auth_method": "tls_client_auth", "tls_client_auth_subject_dn": "CN=svc,O=Example", "tls_client_certificate_bound_access_tokens": true}`,
		`{"client_id": "svc", "token_endpoint_auth_method": "tls_client_auth", "tls_client_auth_san_ip": "192.0.2.7"}`,
		`{"client_id": "dev", "token_endpoint_auth_method": "self_signed_tls_client_auth", "jwks": ` + mtlsKey + `}`,
		`{"client_id": "app", "public": true, "redirect_uris": ["http://app.test/cb"], "tls_client_certificate_bound_access_tokens": true}`,
	} {
		if err := load(on, cl); err != nil {
			t.Errorf("%s: %v", cl, err)
		}
	}
	// Spec: oauth-clients / Two subject settings
	err := load(on, `{"client_id": "svc", "token_endpoint_auth_method": "tls_client_auth", "tls_client_auth_subject_dn": "CN=svc", "tls_client_auth_san_dns": "svc.test"}`)
	if err == nil || !strings.Contains(err.Error(), "tls_client_auth_subject_dn") || !strings.Contains(err.Error(), "tls_client_auth_san_dns") {
		t.Errorf("two subjects: %v", err)
	}
	// Spec: oauth-clients / Method without client certificates
	err = load(`{"self_signed": true}`, `{"client_id": "svc", "token_endpoint_auth_method": "tls_client_auth", "tls_client_auth_subject_dn": "CN=svc"}`)
	if err == nil || !strings.Contains(err.Error(), "tls.client_certificates") {
		t.Errorf("method without client certificates: %v", err)
	}
	for _, c := range []struct{ tls, client, want string }{
		{on, `{"client_id": "svc", "token_endpoint_auth_method": "tls_client_auth"}`, "exactly one"},
		{on, `{"client_id": "svc", "token_endpoint_auth_method": "tls_client_auth", "tls_client_auth_subject_dn": "CN=svc,=x"}`, "tls_client_auth_subject_dn"},
		{on, `{"client_id": "svc", "token_endpoint_auth_method": "tls_client_auth", "tls_client_auth_san_ip": "nope"}`, "tls_client_auth_san_ip"},
		{on, `{"client_id": "svc", "token_endpoint_auth_method": "tls_client_auth", "tls_client_auth_san_uri": "relative"}`, "tls_client_auth_san_uri"},
		{on, `{"client_id": "svc", "token_endpoint_auth_method": "tls_client_auth", "tls_client_auth_san_dns": "svc.test", "client_secret": "s"}`, "client_secret"},
		{on, `{"client_id": "svc", "public": true, "token_endpoint_auth_method": "tls_client_auth", "tls_client_auth_san_dns": "svc.test"}`, "public"},
		{`{"self_signed": true, "client_certificates": true}`, `{"client_id": "svc", "token_endpoint_auth_method": "tls_client_auth", "tls_client_auth_san_dns": "svc.test"}`, "tls.client_ca"},
		{on, `{"client_id": "dev", "token_endpoint_auth_method": "self_signed_tls_client_auth"}`, "jwks"},
		{on, `{"client_id": "web", "client_secret": "s", "tls_client_auth_san_dns": "svc.test"}`, "only for"},
		{`{"self_signed": true}`, `{"client_id": "web", "client_secret": "s", "tls_client_certificate_bound_access_tokens": true}`, "tls.client_certificates"},
	} {
		if err := load(c.tls, c.client); err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: %v, want an error with %q", c.client, err, c.want)
		}
	}
}
