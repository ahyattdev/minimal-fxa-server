package oauth

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestSettingsPage(t *testing.T) {
	mux := http.NewServeMux()
	(&Handler{}).RegisterRoutes(mux)

	for _, path := range []string{"/settings", "/settings/clients", "/settings/avatar/change"} {
		w := httptest.NewRecorder()
		mux.ServeHTTP(w, httptest.NewRequest("GET", path+"?uid=abc&email=someone%40example.com", nil))

		if w.Code != http.StatusOK {
			t.Fatalf("%s: got %d", path, w.Code)
		}
		if strings.Contains(w.Body.String(), "someone") {
			t.Errorf("%s: reflects the query string", path)
		}
		csp := w.Header().Get("Content-Security-Policy")
		for _, want := range []string{"default-src 'none'", "script-src 'sha256-", "style-src 'sha256-", "frame-ancestors 'none'"} {
			if !strings.Contains(csp, want) {
				t.Errorf("%s: CSP missing %q", path, want)
			}
		}
	}
}
