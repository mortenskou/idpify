package server

import (
	"fmt"
	"html/template"
	"net/http"
	"regexp"
	"strings"

	designsystem "github.com/mortenskou/idpify/design-system"
)

// The UI is built from the design system in design-system/: its two
// stylesheets are served as they are, and the templates write its markup
// (ma- classes) by hand. Its React bundle is not used, and nothing is loaded
// from another host.

// reRemoteImport matches a CSS import from another host. The design system's
// components.css imports its fonts from Google Fonts; the content security
// policy forbids that and this server never depends on another host, so such
// lines are left out and the tokens' fallback font stack applies.
var reRemoteImport = regexp.MustCompile(`(?m)^[ \t]*@import\s+url\(['"]?https?:[^\n]*\n?`)

// designCSS holds the design-system stylesheets by the name they are served
// under at /static/ds/. Nothing else from design-system/ is served.
var designCSS = map[string]string{
	"tokens.css":     reRemoteImport.ReplaceAllString(designsystem.Tokens, ""),
	"components.css": reRemoteImport.ReplaceAllString(designsystem.Components, ""),
}

func (s *Server) handleDesignCSS(w http.ResponseWriter, r *http.Request) {
	css, ok := designCSS[r.PathValue("file")]
	if !ok {
		http.NotFound(w, r)
		return
	}
	w.Header().Set("Content-Type", "text/css; charset=utf-8")
	_, _ = w.Write([]byte(css))
}

// iconPaths are the outline icons, drawn on a 24px grid. The first block is
// the design system's own set (design-system/components.js); the second is
// what this UI needs beyond it, drawn in the same style.
var iconPaths = map[string]string{
	"home":         "M3 10.5 12 3l9 7.5V20a1 1 0 0 1-1 1h-5v-6H9v6H4a1 1 0 0 1-1-1z",
	"users":        "M16 21v-2a4 4 0 0 0-4-4H6a4 4 0 0 0-4 4v2M9 11a4 4 0 1 0 0-8 4 4 0 0 0 0 8zM22 21v-2a4 4 0 0 0-3-3.87M16 3.13a4 4 0 0 1 0 7.75",
	"plus":         "M12 5v14M5 12h14",
	"check":        "M5 12.5l4.5 4.5L19 7.5",
	"x":            "M6 6l12 12M18 6 6 18",
	"chevronDown":  "M6 9l6 6 6-6",
	"chevronRight": "M9 6l6 6-6 6",
	"info":         "M12 21a9 9 0 1 0 0-18 9 9 0 0 0 0 18zM12 11v5M12 8h.01",
	"alert":        "M12 3 2 20h20zM12 10v4M12 17h.01",
	"checkCircle":  "M12 21a9 9 0 1 0 0-18 9 9 0 0 0 0 18zM8 12l3 3 5-6",
	"xCircle":      "M12 21a9 9 0 1 0 0-18 9 9 0 0 0 0 18zM9 9l6 6M15 9l-6 6",
	"inbox":        "M3 13h5l2 3h4l2-3h5M5 5h14l2 8v6a1 1 0 0 1-1 1H4a1 1 0 0 1-1-1v-6z",
	"logout":       "M15 4h4a1 1 0 0 1 1 1v14a1 1 0 0 1-1 1h-4M10 17l5-5-5-5M15 12H3",
	"download":     "M12 4v12M7 11l5 5 5-5M4 20h16",

	"user":   "M20 21v-2a4 4 0 0 0-4-4H8a4 4 0 0 0-4 4v2M12 11a4 4 0 1 0 0-8 4 4 0 0 0 0 8z",
	"app":    "M4 5h16a1 1 0 0 1 1 1v12a1 1 0 0 1-1 1H4a1 1 0 0 1-1-1V6a1 1 0 0 1 1-1zM3 9h18M6.5 7h.01M9.5 7h.01",
	"shield": "M12 3l8 3v6c0 4.5-3.2 8-8 9-4.8-1-8-4.5-8-9V6zM9 12l2 2 4-4",
	"clock":  "M12 21a9 9 0 1 0 0-18 9 9 0 0 0 0 18zM12 7v5l3 2",
	"gauge":  "M12 14l4-4M3.34 19a10 10 0 1 1 17.32 0",
	"moon":   "M20 14.5A8 8 0 1 1 9.5 4a6.5 6.5 0 0 0 10.5 10.5z",
	"sun":    "M12 16a4 4 0 1 0 0-8 4 4 0 0 0 0 8zM12 2v2M12 20v2M4.9 4.9l1.4 1.4M17.7 17.7l1.4 1.4M2 12h2M20 12h2M4.9 19.1l1.4-1.4M17.7 6.3l1.4-1.4",
	"copy":   "M9 9h10a1 1 0 0 1 1 1v10a1 1 0 0 1-1 1H9a1 1 0 0 1-1-1V10a1 1 0 0 1 1-1zM5 15H4a1 1 0 0 1-1-1V4a1 1 0 0 1 1-1h10a1 1 0 0 1 1 1v1",
	"key":    "M8 19a4 4 0 1 0 0-8 4 4 0 0 0 0 8zM10.8 12.2 20 3M16 7l3 3M13.5 9.5l2 2",
	"sync":   "M20 11a8 8 0 0 0-14.3-4.9L4 8M4 4v4h4M4 13a8 8 0 0 0 14.3 4.9L20 16M20 20v-4h-4",
}

// icon renders one icon as inline SVG, which the content security policy
// allows (it carries no style attribute). Optional arguments: a size in
// pixels (20 by default) and extra class names.
func icon(name string, opts ...any) (template.HTML, error) {
	path, ok := iconPaths[name]
	if !ok {
		return "", fmt.Errorf("no icon named %q", name)
	}
	size, class := 20, "ma-icon"
	for _, o := range opts {
		switch v := o.(type) {
		case int:
			size = v
		case string:
			class += " " + v
		default:
			return "", fmt.Errorf("icon %q: unexpected argument %v", name, o)
		}
	}
	return template.HTML(fmt.Sprintf(`<svg class="%s" width="%d" height="%d" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.75" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="%s"/></svg>`,
		template.HTMLEscapeString(class), size, size, path)), nil
}

// dict builds a map from key/value pairs, to pass several values to a
// shared template.
func dict(kv ...any) (map[string]any, error) {
	if len(kv)%2 != 0 {
		return nil, fmt.Errorf("dict: odd number of arguments")
	}
	m := make(map[string]any, len(kv)/2)
	for i := 0; i < len(kv); i += 2 {
		k, ok := kv[i].(string)
		if !ok {
			return nil, fmt.Errorf("dict: key %v is not a string", kv[i])
		}
		m[k] = kv[i+1]
	}
	return m, nil
}

// initial is the first letter of a name, upper-cased, for an avatar.
func initial(name string) string {
	for _, r := range strings.TrimSpace(name) {
		return strings.ToUpper(string(r))
	}
	return "?"
}
