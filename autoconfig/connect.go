package autoconfig

import (
	_ "embed"
	"html/template"
	"log/slog"
	"net/http"
	"strings"
)

//go:embed connect.html
var connectHTML string

var connectTemplate = template.Must(template.New("connect").Parse(connectHTML))

// handleConnect explains how to add a device. Firefox links here for
// "Connect another device".
func (h *Handler) handleConnect(w http.ResponseWriter, r *http.Request) {
	accounts := strings.TrimSuffix(h.Config.AuthServerBaseURL, "/auth")

	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Content-Security-Policy", "default-src 'none'; style-src 'unsafe-inline'; frame-ancestors 'none'")
	w.Header().Set("Referrer-Policy", "no-referrer")
	err := connectTemplate.Execute(w, map[string]any{
		"Accounts": accounts,
		"Sync":     h.Config.TokenServerBaseURL,
		"Insecure": strings.HasPrefix(accounts, "http://"),
	})
	if err != nil {
		slog.Warn("Failed to render connect page", "error", err)
	}
}
