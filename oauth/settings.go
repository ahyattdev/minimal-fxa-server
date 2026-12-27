package oauth

import (
	"crypto/sha256"
	_ "embed"
	"encoding/base64"
	"net/http"
	"strings"
)

// settingsHTML is the read-only account page behind Firefox's "Manage account".
// It holds no user data: the page gets the session from Firefox and calls the API.
//
//go:embed settings.html
var settingsHTML string

var settingsCSP = pageCSP(settingsHTML)

// pageCSP only allows the page's own inline script and style
func pageCSP(page string) string {
	return "default-src 'none'; connect-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'" +
		"; script-src " + inlineHash(page, "script") +
		"; style-src " + inlineHash(page, "style")
}

// inlineHash returns the CSP source for the contents of the page's inline tag
func inlineHash(page, tag string) string {
	_, rest, _ := strings.Cut(page, "<"+tag+">")
	content, _, _ := strings.Cut(rest, "</"+tag+">")
	sum := sha256.Sum256([]byte(content))
	return "'sha256-" + base64.StdEncoding.EncodeToString(sum[:]) + "'"
}

func handleSettings(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Content-Security-Policy", settingsCSP)
	w.Header().Set("Referrer-Policy", "no-referrer")
	w.Header().Set("Cache-Control", "no-store")
	w.Write([]byte(settingsHTML))
}
