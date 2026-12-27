package oauth

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/ahyattdev/minimal-fxa-server/database"
)

// Needs a disposable Postgres database in TEST_DATABASE_URI
func TestAuthCodePKCE(t *testing.T) {
	uri := os.Getenv("TEST_DATABASE_URI")
	if uri == "" {
		t.Skip("TEST_DATABASE_URI not set")
	}
	db, err := database.Connect(uri)
	if err != nil {
		t.Fatal(err)
	}
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	mux := http.NewServeMux()
	NewHandler("https://auth.example.com", nil, db, key, VAPIDConfig{}).RegisterRoutes(mux)

	random := func() string {
		b := make([]byte, 32)
		rand.Read(b)
		return hex.EncodeToString(b)
	}
	const verifier = "a-verifier-that-is-long-enough-to-be-realistic"
	sum := sha256.Sum256([]byte(verifier))
	challenge := base64URLEncode(sum[:])

	newCode := func(change func(*database.AuthCode)) string {
		c := &database.AuthCode{Code: random(), ClientID: "client", CodeChallenge: challenge, CodeChallengeMethod: "S256",
			UserID: random()[:32], Email: "a@example.com", ExpiresAt: time.Now().Add(time.Minute)}
		if change != nil {
			change(c)
		}
		if err := db.Create(c).Error; err != nil {
			t.Fatal(err)
		}
		return c.Code
	}

	routes := map[string]func(code, clientID, verifier string) *http.Request{
		"/auth/v1/oauth/token": func(code, clientID, verifier string) *http.Request {
			body, _ := json.Marshal(map[string]string{"grant_type": "authorization_code", "code": code, "client_id": clientID, "code_verifier": verifier})
			return httptest.NewRequest("POST", "/auth/v1/oauth/token", strings.NewReader(string(body)))
		},
		"/oauth/v1/token": func(code, clientID, verifier string) *http.Request {
			form := url.Values{"code": {code}, "client_id": {clientID}, "code_verifier": {verifier}}
			r := httptest.NewRequest("POST", "/oauth/v1/token", strings.NewReader(form.Encode()))
			r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			return r
		},
	}
	for path, request := range routes {
		redeem := func(code, clientID, verifier string) int {
			w := httptest.NewRecorder()
			mux.ServeHTTP(w, request(code, clientID, verifier))
			return w.Code
		}

		code := newCode(nil)
		if got := redeem(code, "client", verifier); got != http.StatusOK {
			t.Errorf("%s valid: got %d", path, got)
		}
		if got := redeem(code, "client", verifier); got != http.StatusBadRequest {
			t.Errorf("%s reused: got %d", path, got)
		}

		for name, c := range map[string]struct {
			change             func(*database.AuthCode)
			clientID, verifier string
		}{
			"no verifier":    {nil, "client", ""},
			"wrong verifier": {nil, "client", "wrong"},
			"wrong client":   {nil, "other", verifier},
			"no challenge":   {func(a *database.AuthCode) { a.CodeChallenge, a.CodeChallengeMethod = "", "" }, "client", verifier},
			"plain":          {func(a *database.AuthCode) { a.CodeChallenge, a.CodeChallengeMethod = verifier, "plain" }, "client", verifier},
			"expired":        {func(a *database.AuthCode) { a.ExpiresAt = time.Now().Add(-time.Minute) }, "client", verifier},
		} {
			if got := redeem(newCode(c.change), c.clientID, c.verifier); got != http.StatusBadRequest {
				t.Errorf("%s %s: got %d", path, name, got)
			}
		}

		// A failed attempt uses up the code
		code = newCode(nil)
		redeem(code, "client", "wrong")
		if got := redeem(code, "client", verifier); got != http.StatusBadRequest {
			t.Errorf("%s after failed attempt: got %d", path, got)
		}

		code = newCode(nil)
		var successes atomic.Int32
		var wg sync.WaitGroup
		for range 10 {
			wg.Go(func() {
				if redeem(code, "client", verifier) == http.StatusOK {
					successes.Add(1)
				}
			})
		}
		wg.Wait()
		if n := successes.Load(); n != 1 {
			t.Errorf("%s concurrent: %d successes", path, n)
		}
	}
}
