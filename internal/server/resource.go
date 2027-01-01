package server

import (
	"fmt"
	"net/url"
	"slices"
	"strings"

	"github.com/mortenskou/idpify/internal/store"
)

// Resource indicators (RFC 8707). A resource names an API as
// api://<client_id>, or as the API client's ID when that is an absolute
// URI. At /authorize, /par and the client credentials, password and
// token-exchange grants it is turned into the API's scopes
// (resourceScope); at the code and refresh grants it must name the API
// the tokens are for (checkResource). The provider surface does not read
// it.

// resourceAPI finds the API client that resource indicators name.
func (s *Server) resourceAPI(res []string) (*store.Client, *oauthError) {
	target := func(desc string) (*store.Client, *oauthError) {
		return nil, &oauthError{400, "invalid_target", desc}
	}
	if len(res) > 1 {
		return target("give one resource: IdPify's tokens are for one API")
	}
	r := res[0]
	u, err := url.Parse(r)
	if (err != nil || !u.IsAbs() || strings.Contains(r, "#")) && !s.prof.resource {
		return target(fmt.Sprintf("resource %q must be an absolute URI without a fragment (RFC 8707), such as api://<client_id>", r))
	}
	id := r
	if rest, ok := strings.CutPrefix(r, "api://"); ok {
		id = strings.TrimSuffix(rest, "/")
	}
	c, err := s.store.Client(id)
	if err != nil || len(c.APIScopes) == 0 {
		if c, err = s.store.Client(r); err != nil || len(c.APIScopes) == 0 {
			return target(fmt.Sprintf("resource %q names no API: use api://<client_id> of a client with API scopes, or the ID of one whose ID is a URI", r))
		}
	}
	return c, nil
}

// resourceScope turns a request's scope and resource indicators into API
// scopes: names the API exposes become its scopes, and with none the
// request asks for all of them. A scope naming another API is refused.
func (s *Server) resourceScope(res []string, scope string) (string, *oauthError) {
	if len(res) == 0 {
		return scope, nil
	}
	api, oerr := s.resourceAPI(res)
	if oerr != nil {
		return "", oerr
	}
	var out []string
	named := false
	for sc := range strings.FieldsSeq(scope) {
		if slices.Contains(oidcScopes, sc) || slices.Contains(s.prof.extraScopes, sc) {
			out = append(out, sc)
			continue
		}
		if id, _, ok := apiScopeParts(sc); ok {
			if c, err := s.store.Client(id); err == nil && len(c.APIScopes) > 0 {
				if c.ID != api.ID {
					return "", &oauthError{400, "invalid_target", fmt.Sprintf("scope %q names the API %q, but resource names %q", sc, c.ID, api.ID)}
				}
				out, named = append(out, sc), true
				continue
			}
		}
		if slices.Contains(api.APIScopes, sc) {
			out, named = append(out, "api://"+api.ID+"/"+sc), true
			continue
		}
		out = append(out, sc)
	}
	if !named {
		out = append(out, "api://"+api.ID+"/.default")
	}
	return strings.Join(out, " "), nil
}

// checkResource refuses resource indicators that do not name the API the
// tokens of req are for.
func (s *Server) checkResource(res []string, req apiRequest) *oauthError {
	if len(res) == 0 {
		return nil
	}
	api, oerr := s.resourceAPI(res)
	if oerr != nil {
		return oerr
	}
	t, _, oerr := s.apiFor(req)
	if oerr != nil {
		return oerr
	}
	if t == nil || t.Client.ID != api.ID {
		return &oauthError{400, "invalid_target", fmt.Sprintf("resource names the API %q, which this grant's tokens are not for", api.ID)}
	}
	return nil
}

// oidcScopesOf keeps the OpenID Connect scopes of a scope string.
func oidcScopesOf(scope string) string {
	var out []string
	for sc := range strings.FieldsSeq(scope) {
		if slices.Contains(oidcScopes, sc) {
			out = append(out, sc)
		}
	}
	return strings.Join(out, " ")
}
