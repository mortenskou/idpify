// Package docs makes the test API's OpenAPI description available to the
// server, so the document served is the one in this directory.
package docs

import _ "embed"

// TestAPIOpenAPI is test-api.openapi.json: the OpenAPI 3.1 description of
// the test API.
//
//go:embed test-api.openapi.json
var TestAPIOpenAPI []byte
