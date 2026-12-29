package server

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"strings"

	"github.com/mortenskou/idpify/internal/jose"
)

// Software statements (RFC 7591 section 2.3): a JWT from a trusted issuer
// (registration.software_statements) holding client metadata, which takes
// precedence over the registration's plain members.

// statementJWTClaims are the statement's own claims, not metadata.
var statementJWTClaims = map[string]bool{"iss": true, "sub": true, "aud": true, "exp": true, "nbf": true, "iat": true, "jti": true}

func invalidStatement(desc string) error {
	return &metadataError{"invalid_software_statement", desc}
}

// softwareStatement handles the members' software_statement: it verifies
// it with the keys of the issuer its iss names and writes its metadata
// claims over the members. It returns the statement, "" for none.
func (s *Server) softwareStatement(in map[string]json.RawMessage) (string, error) {
	cfg := s.cfg.Registration.SoftwareStatements
	raw, ok := in["software_statement"]
	if !ok {
		if cfg.Required {
			return "", invalidStatement("a software_statement signed by a trusted issuer is required to register")
		}
		return "", nil
	}
	var tok string
	if err := json.Unmarshal(raw, &tok); err != nil {
		return "", invalidStatement("software_statement must be a string holding a JWT")
	}
	if len(cfg.Issuers) == 0 {
		return "", &metadataError{"unapproved_software_statement", "this server trusts no software statement issuers"}
	}
	// The issuer is read unverified only to choose its keys.
	iss, err := unverifiedIssuer(tok)
	if err != nil {
		return "", invalidStatement("software_statement: " + err.Error())
	}
	var keys json.RawMessage
	for _, is := range cfg.Issuers {
		if is.Issuer == iss {
			keys = is.JWKS
		}
	}
	if keys == nil {
		return "", &metadataError{"unapproved_software_statement", fmt.Sprintf("software statements from issuer %q are not trusted", iss)}
	}
	ks, err := jose.ParseClientKeys(keys)
	if err != nil {
		return "", invalidStatement("the issuer's key set is not usable")
	}
	_, claims, err := jose.VerifyClientJWT(tok, ks)
	if err != nil {
		return "", invalidStatement("software_statement: " + err.Error())
	}
	if claims["iss"] != iss {
		return "", invalidStatement("software_statement: iss changed")
	}
	now := s.realNow() // the issuer's clock, not the test clock
	if _, ok := claims["exp"]; ok {
		if v, ok := jose.NumericClaim(claims, "exp"); !ok || now.Add(-jwtLeeway).Unix() >= v {
			return "", invalidStatement("software_statement: it expired (exp)")
		}
	}
	if _, ok := claims["nbf"]; ok {
		if v, ok := jose.NumericClaim(claims, "nbf"); !ok || v > now.Add(jwtLeeway).Unix() {
			return "", invalidStatement("software_statement: it is not valid yet (nbf)")
		}
	}
	for name, v := range claims {
		if statementJWTClaims[name] || name == "software_statement" {
			continue
		}
		b, err := json.Marshal(v)
		if err != nil {
			return "", invalidStatement("software_statement: claim " + name + " cannot be read")
		}
		in[name] = b
	}
	return tok, nil
}

// unverifiedIssuer reads iss from a JWT's payload without verifying it.
func unverifiedIssuer(tok string) (string, error) {
	parts := strings.Split(tok, ".")
	if len(parts) != 3 {
		return "", fmt.Errorf("it is not a signed JWT")
	}
	payload, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return "", fmt.Errorf("its payload is not base64url")
	}
	var c struct {
		Iss any `json:"iss"`
	}
	if err := json.Unmarshal(payload, &c); err != nil {
		return "", fmt.Errorf("its payload is not a JSON object")
	}
	iss, ok := c.Iss.(string)
	if !ok || iss == "" {
		return "", fmt.Errorf("it has no iss naming its issuer")
	}
	return iss, nil
}
