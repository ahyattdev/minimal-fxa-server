package autoconfig

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestConnectPage(t *testing.T) {
	mux := http.NewServeMux()
	NewHandler("https://accounts.example.com", "https://sync.example.com").RegisterRoutes(mux)

	for _, path := range []string{"/connect_another_device", "/pair"} {
		w := httptest.NewRecorder()
		mux.ServeHTTP(w, httptest.NewRequest("GET", path+"?email=someone%40example.com", nil))

		if w.Code != http.StatusOK {
			t.Fatalf("%s: got %d", path, w.Code)
		}
		body := w.Body.String()
		for _, want := range []string{"<code>https://accounts.example.com</code>", "<code>https://sync.example.com</code>"} {
			if !strings.Contains(body, want) {
				t.Errorf("%s: missing %q", path, want)
			}
		}
		for _, unwanted := range []string{"someone", "allowHttp"} {
			if strings.Contains(body, unwanted) {
				t.Errorf("%s: contains %q", path, unwanted)
			}
		}
	}
}
