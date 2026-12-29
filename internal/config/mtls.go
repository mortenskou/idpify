package config

import (
	"errors"
	"fmt"
	"maps"
	"net/netip"
	"net/url"
	"slices"
	"strings"

	"github.com/mortenskou/idpify/internal/mtls"
)

// The mutual TLS client authentication methods (RFC 8705 section 2).
const (
	AuthTLSClient           = "tls_client_auth"
	AuthSelfSignedTLSClient = "self_signed_tls_client_auth"
)

// IsMTLSMethod reports whether a token_endpoint_auth_method is one of the
// two mutual TLS methods.
func IsMTLSMethod(m string) bool { return m == AuthTLSClient || m == AuthSelfSignedTLSClient }

// The kinds of subject a tls_client_auth client is matched by; the
// setting is "tls_client_auth_" followed by the kind.
const (
	SubjectDN = "subject_dn"
	SANDNS    = "san_dns"
	SANURI    = "san_uri"
	SANIP     = "san_ip"
	SANEmail  = "san_email"
)

// SubjectKinds are the kinds in the order settings and forms list them.
var SubjectKinds = []string{SubjectDN, SANDNS, SANURI, SANIP, SANEmail}

// SubjectSetting is the setting name of a subject kind.
func SubjectSetting(kind string) string { return "tls_client_auth_" + kind }

// ClientMTLS is what the mutual TLS rules look at in a client, wherever
// it comes from (the file, the admin form, registration, the test API).
type ClientMTLS struct {
	Public      bool
	AuthMethod  string
	Secret      string
	Subjects    map[string]string // kind to value, set values only
	HasKeys     bool              // jwks or jwks_uri
	BoundTokens bool
}

// MTLS returns the client's mutual TLS settings for CheckClientMTLS.
func (cl *ClientSeed) MTLS() ClientMTLS {
	m := ClientMTLS{Public: cl.Public, AuthMethod: cl.TokenEndpointAuthMethod, Secret: cl.ClientSecret,
		HasKeys: len(cl.JWKS) > 0 || cl.JWKSURI != "", BoundTokens: cl.TLSClientCertificateBoundAccessTokens, Subjects: map[string]string{}}
	for kind, v := range map[string]string{SubjectDN: cl.TLSClientAuthSubjectDN, SANDNS: cl.TLSClientAuthSANDNS,
		SANURI: cl.TLSClientAuthSANURI, SANIP: cl.TLSClientAuthSANIP, SANEmail: cl.TLSClientAuthSANEmail} {
		if v != "" {
			m.Subjects[kind] = v
		}
	}
	return m
}

// CheckClientMTLS is the one check of a client's mutual TLS settings
// against the server's TLS settings. Errors name the setting.
func (c *Config) CheckClientMTLS(m ClientMTLS) error {
	mtlsMethod := IsMTLSMethod(m.AuthMethod)
	if (mtlsMethod || m.BoundTokens) && !c.TLS.ClientCertificates {
		what := "token_endpoint_auth_method " + m.AuthMethod
		if !mtlsMethod {
			what = "tls_client_certificate_bound_access_tokens"
		}
		return fmt.Errorf("%s needs the server to ask for client certificates; set tls.client_certificates", what)
	}
	if !mtlsMethod {
		if m.AuthMethod != AuthTLSClient && len(m.Subjects) > 0 {
			return fmt.Errorf("%s is only for token_endpoint_auth_method tls_client_auth", SubjectSetting(slices.Sorted(maps.Keys(m.Subjects))[0]))
		}
		return nil
	}
	switch {
	case m.Public:
		return fmt.Errorf("token_endpoint_auth_method %s is for confidential clients; remove public", m.AuthMethod)
	case m.Secret != "":
		return fmt.Errorf("token_endpoint_auth_method %s authenticates with a certificate; remove client_secret", m.AuthMethod)
	}
	if m.AuthMethod == AuthSelfSignedTLSClient {
		if len(m.Subjects) > 0 {
			return fmt.Errorf("%s is only for token_endpoint_auth_method tls_client_auth", SubjectSetting(slices.Sorted(maps.Keys(m.Subjects))[0]))
		}
		if !m.HasKeys {
			return errors.New("token_endpoint_auth_method self_signed_tls_client_auth needs the client's certificates, as x5c of keys in jwks or at jwks_uri")
		}
		return nil
	}
	if c.TLS.ClientCA == "" {
		return errors.New("token_endpoint_auth_method tls_client_auth needs tls.client_ca, the CAs its certificate chains to")
	}
	var names []string
	for _, k := range SubjectKinds {
		if _, ok := m.Subjects[k]; ok {
			names = append(names, SubjectSetting(k))
		}
	}
	if len(names) != 1 {
		all := make([]string, len(SubjectKinds))
		for i, k := range SubjectKinds {
			all[i] = SubjectSetting(k)
		}
		got := "none"
		if len(names) > 0 {
			got = strings.Join(names, " and ")
		}
		return fmt.Errorf("token_endpoint_auth_method tls_client_auth needs exactly one of %s (got %s)", strings.Join(all, ", "), got)
	}
	for kind, v := range m.Subjects {
		if err := CheckSubject(kind, v); err != nil {
			return err
		}
	}
	return nil
}

// CheckSubject checks one subject setting's value.
func CheckSubject(kind, v string) error {
	name := SubjectSetting(kind)
	switch kind {
	case SubjectDN:
		if _, err := mtls.ParseDN(v); err != nil {
			return fmt.Errorf("%s %q is not an RFC 4514 distinguished name: %v", name, v, err)
		}
	case SANIP:
		if _, err := netip.ParseAddr(v); err != nil {
			return fmt.Errorf("%s %q is not an IP address", name, v)
		}
	case SANURI:
		if u, err := url.Parse(v); err != nil || !u.IsAbs() {
			return fmt.Errorf("%s %q is not an absolute URI", name, v)
		}
	case SANDNS, SANEmail:
		if strings.TrimSpace(v) != v || v == "" {
			return fmt.Errorf("%s %q must not be empty or start or end with a space", name, v)
		}
	default:
		return fmt.Errorf("unknown certificate subject kind %q", kind)
	}
	return nil
}

// checkTLS checks the TLS settings that ask for client certificates.
func (c *Config) checkTLS() error {
	if c.TLS.ClientCertificates && c.TLS.Cert == "" && !c.TLS.SelfSigned {
		return errors.New("tls.client_certificates needs TLS: set tls.cert and tls.key, or tls.self_signed")
	}
	if c.TLS.ClientCA != "" && !c.TLS.ClientCertificates {
		return errors.New("tls.client_ca is only read with tls.client_certificates; set it, or remove tls.client_ca")
	}
	return nil
}
