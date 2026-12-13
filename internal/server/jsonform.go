package server

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime"
	"net/http"
	"net/url"
	"slices"
)

// parseTokenForm parses a request to an endpoint that takes form
// parameters (token, revocation, device authorization). At the profile's
// JSON paths (Auth0's /oauth/*, whose SDKs post JSON) a body of type
// application/json is read as one object of string (or null) values, with the same
// meaning as the form fields of the same names. Every other path reads
// forms only, as without a profile.
func (s *Server) parseTokenForm(r *http.Request) error {
	if slices.Contains(s.prof.jsonPaths, r.URL.Path) {
		if mt, _, err := mime.ParseMediaType(r.Header.Get("Content-Type")); err == nil && mt == "application/json" {
			v, err := decodeJSONForm(r.Body)
			if err != nil {
				return fmt.Errorf("a JSON body must be one object whose values are strings (or null), each key once: %w", err)
			}
			r.PostForm = v
			r.Form = url.Values{}
			for k, vs := range v {
				r.Form[k] = append(r.Form[k], vs...)
			}
			for k, vs := range r.URL.Query() {
				r.Form[k] = append(r.Form[k], vs...)
			}
		}
	}
	return r.ParseForm()
}

// decodeJSONForm reads one JSON object whose values are strings or null,
// token by token, so a repeated key, a value of another type and anything
// after the object are refused. A null is a parameter left out, as SDKs
// such as auth0-python send for unset optional parameters. The body is
// already limited in size by the middleware.
func decodeJSONForm(body io.Reader) (url.Values, error) {
	dec := json.NewDecoder(body)
	if t, err := dec.Token(); err != nil || t != json.Delim('{') {
		return nil, errors.New("the body is not a JSON object")
	}
	v, seen := url.Values{}, map[string]bool{}
	for dec.More() {
		t, err := dec.Token()
		if err != nil {
			return nil, err
		}
		k, _ := t.(string)
		if seen[k] {
			return nil, fmt.Errorf("%q is repeated", k)
		}
		seen[k] = true
		t, err = dec.Token()
		if err != nil {
			return nil, err
		}
		switch x := t.(type) {
		case nil:
		case string:
			v.Set(k, x)
		default:
			return nil, fmt.Errorf("the value of %q is not a string", k)
		}
	}
	if t, err := dec.Token(); err != nil || t != json.Delim('}') {
		return nil, errors.New("the object is not closed")
	}
	if _, err := dec.Token(); err != io.EOF {
		return nil, errors.New("there is more after the object")
	}
	return v, nil
}
