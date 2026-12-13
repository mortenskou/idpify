// Package designsystem makes the design system's stylesheets available to
// the server, so the UI is styled by the files in this directory and not by
// a copy of them.
package designsystem

import _ "embed"

// Tokens is tokens.css: the design tokens as CSS custom properties.
//
//go:embed tokens.css
var Tokens string

// Components is components.css: the ma- component classes.
//
//go:embed components.css
var Components string
