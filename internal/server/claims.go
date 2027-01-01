package server

// The claims request parameter (OpenID Connect Core 5.5): an app asks for
// single claims for the ID token or userinfo, and for an essential acr.
// The request travels as its JSON text on the Pending, the code and the
// refresh grant; claimsFor decides what a token gets.

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"slices"
	"strings"

	"github.com/mortenskou/idpify/internal/store"
)

// claimRule is one requested claim: null in the request, or an object.
type claimRule struct {
	Essential bool
	Value     any
	Values    []any
}

// claimsRequest is a parsed claims parameter.
type claimsRequest struct {
	IDToken, Userinfo map[string]claimRule
}

// parseClaimsRequest reads a claims parameter. Members other than id_token
// and userinfo are ignored (the specification allows extensions), as are
// unknown members of a claim's object.
func parseClaimsRequest(raw string) (*claimsRequest, error) {
	var top map[string]json.RawMessage
	dec := json.NewDecoder(strings.NewReader(raw))
	if err := dec.Decode(&top); err != nil || top == nil {
		return nil, fmt.Errorf("claims must be a JSON object with id_token and userinfo members")
	}
	// Only white space may follow the object. More() is false before a
	// closing bracket, so a stray "}" or "]" is caught by reading on.
	if _, err := dec.Token(); err != io.EOF {
		return nil, fmt.Errorf("claims must be one JSON object")
	}
	cr := &claimsRequest{}
	for _, m := range []struct {
		name string
		dst  *map[string]claimRule
	}{{"id_token", &cr.IDToken}, {"userinfo", &cr.Userinfo}} {
		v, ok := top[m.name]
		if !ok || bytes.Equal(bytes.TrimSpace(v), []byte("null")) {
			continue
		}
		var claims map[string]json.RawMessage
		if err := json.Unmarshal(v, &claims); err != nil || claims == nil {
			return nil, fmt.Errorf("claims: %s must be an object naming claims", m.name)
		}
		*m.dst = map[string]claimRule{}
		for name, rv := range claims {
			var rule claimRule
			if !bytes.Equal(bytes.TrimSpace(rv), []byte("null")) {
				var o struct {
					Essential json.RawMessage `json:"essential"`
					Value     any             `json:"value"`
					Values    json.RawMessage `json:"values"`
				}
				if err := json.Unmarshal(rv, &o); err != nil {
					return nil, fmt.Errorf("claims: %s.%s must be null or an object", m.name, name)
				}
				if o.Essential != nil && json.Unmarshal(o.Essential, &rule.Essential) != nil {
					return nil, fmt.Errorf("claims: %s.%s.essential must be true or false", m.name, name)
				}
				if o.Values != nil && json.Unmarshal(o.Values, &rule.Values) != nil {
					return nil, fmt.Errorf("claims: %s.%s.values must be an array", m.name, name)
				}
				rule.Value = o.Value
			}
			(*m.dst)[name] = rule
		}
	}
	return cr, nil
}

// heldClaims are the user claims a claims request can add, with the scopes
// that carry each anyway.
var heldClaims = map[string][]string{
	"name":               {"profile"},
	"preferred_username": {"profile"},
	"email":              {"email"},
	"email_verified":     {"email"},
	"groups":             {"groups", "profile"},
}

// coveredByScope reports whether one of the scopes carries the claim.
func coveredByScope(claim, scope string) bool {
	sc := strings.Fields(scope)
	return slices.ContainsFunc(heldClaims[claim], func(s string) bool { return slices.Contains(sc, s) })
}

// claimValue is the user's value of a held claim, and whether there is one.
func claimValue(u *store.User, claim string) (any, bool) {
	switch claim {
	case "name":
		return u.Name, true
	case "preferred_username":
		return u.Username, true
	case "email", "email_verified":
		if u.Email == "" {
			return nil, false
		}
		if claim == "email" {
			return u.Email, true
		}
		return true, true
	case "groups":
		return u.Groups, len(u.Groups) > 0
	}
	return nil, false
}

// requestedClaims adds to m the held claims of rules the client's reach
// allows: every one with the claims reach (extras beyond the scope were
// agreed to before the request got here), only those the scope covers
// with the scopes reach.
func requestedClaims(m map[string]any, c *store.Client, u *store.User, scope string, rules map[string]claimRule) {
	for name := range rules {
		if _, held := heldClaims[name]; !held || (c.ClaimsParameter == store.ClaimsWithinScopes && !coveredByScope(name, scope)) {
			continue
		}
		if v, ok := claimValue(u, name); ok {
			m[name] = v
		}
	}
}

// claimsNames are the held claims the rules ask for, sorted.
func claimsNames(rules map[string]claimRule) []string {
	var out []string
	for name := range rules {
		if _, held := heldClaims[name]; held {
			out = append(out, name)
		}
	}
	slices.Sort(out)
	return out
}

// parsedClaims parses a claims request the IdP already accepted; "" and
// anything unreadable are no request.
func parsedClaims(raw string) *claimsRequest {
	if raw == "" {
		return nil
	}
	cr, err := parseClaimsRequest(raw)
	if err != nil {
		return nil
	}
	return cr
}

// tokenKey is the key of an access token in userinfoClaims: its SHA-256,
// so the cache holds no usable token.
func tokenKey(tok string) string {
	sum := sha256.Sum256([]byte(tok))
	return hex.EncodeToString(sum[:])
}

// What an essential acr request asks of the sign-in.
const (
	acrAny   = iota // no essential acr request, or one that 1fa meets
	acrMFA          // only mfa meets it
	acrUnmet        // neither 1fa nor mfa meets it
)

// essentialACR reads an essential acr request of the ID token (OpenID
// Connect Core 5.5.1.1): its value and values are the acceptable levels. A
// voluntary request changes nothing.
func essentialACR(cr *claimsRequest) int {
	rule, ok := cr.IDToken["acr"]
	if !ok || !rule.Essential {
		return acrAny
	}
	var levels []any
	if rule.Value != nil {
		levels = append(levels, rule.Value)
	}
	levels = append(levels, rule.Values...)
	switch {
	case len(levels) == 0 || slices.Contains(levels, any("1fa")):
		return acrAny
	case slices.Contains(levels, any("mfa")):
		return acrMFA
	}
	return acrUnmet
}

// requestedSubject is the sub value a claims request names, for the ID
// token or userinfo.
func requestedSubject(cr *claimsRequest) (string, bool) {
	if cr == nil {
		return "", false
	}
	for _, rules := range []map[string]claimRule{cr.IDToken, cr.Userinfo} {
		if v, ok := rules["sub"].Value.(string); ok {
			return v, true
		}
	}
	return "", false
}

// claimItemPrefix marks a claim in consent: the consent page lists a
// requested claim that the scope does not cover as "claim:<name>", next to
// the scopes, and the stored consent keeps it with them.
const claimItemPrefix = "claim:"

// claimDescriptions say in plain words what a claim gives the app.
var claimDescriptions = map[string]string{
	"name":               "Your name",
	"preferred_username": "Your username",
	"email":              "Your email address",
	"email_verified":     "Whether your email address is verified",
	"groups":             "The groups you belong to",
}

// extraClaims are the held claims the claims request asks for (ID token or
// userinfo) that scope does not cover, sorted; none for a client whose
// reach is the scopes.
func extraClaims(c *store.Client, scope, raw string) []string {
	cr := parsedClaims(raw)
	if cr == nil || c.ClaimsParameter == store.ClaimsWithinScopes {
		return nil
	}
	var out []string
	for _, rules := range []map[string]claimRule{cr.IDToken, cr.Userinfo} {
		for _, name := range claimsNames(rules) {
			if !coveredByScope(name, scope) && !slices.Contains(out, name) {
				out = append(out, name)
			}
		}
	}
	slices.Sort(out)
	return out
}

// consentItems is what the user agrees to for the request: its scopes, then
// a claim item for each extra claim.
func consentItems(c *store.Client, p *Pending) string {
	items := p.Scope
	for _, name := range extraClaims(c, p.Scope, p.Claims) {
		items += " " + claimItemPrefix + name
	}
	return strings.TrimSpace(items)
}

// splitConsent separates granted consent items into the scope and the
// claims granted beyond it.
func splitConsent(granted string) (scope string, claims []string) {
	var sc []string
	for item := range strings.FieldsSeq(granted) {
		if name, ok := strings.CutPrefix(item, claimItemPrefix); ok {
			claims = append(claims, name)
		} else {
			sc = append(sc, item)
		}
	}
	return strings.Join(sc, " "), claims
}

// narrowClaims drops from a claims request the held claims that neither
// scope nor granted covers, so what the user unchecked is not issued.
// Everything else (unknown claims, acr, sub, values) stays as sent.
// A value that does not parse (the IdP checked it when it was accepted)
// is dropped whole, never kept as sent.
func narrowClaims(raw, scope string, granted []string) string {
	var top map[string]any
	if raw == "" || json.Unmarshal([]byte(raw), &top) != nil {
		return ""
	}
	for _, member := range []string{"id_token", "userinfo"} {
		claims, _ := top[member].(map[string]any)
		for name := range claims {
			if _, held := heldClaims[name]; held && !coveredByScope(name, scope) && !slices.Contains(granted, name) {
				delete(claims, name)
			}
		}
	}
	b, err := json.Marshal(top)
	if err != nil {
		return ""
	}
	return string(b)
}
