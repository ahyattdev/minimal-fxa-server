package oauth

import (
	"crypto/rand"
	"crypto/rsa"
	"encoding/hex"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/ahyattdev/minimal-fxa-server/database"
	"github.com/hiyosi/hawk"
)

// Needs a disposable Postgres database in TEST_DATABASE_URI
func TestSessionAuth(t *testing.T) {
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

	sessionToken := make([]byte, 32)
	rand.Read(sessionToken)
	tokenID, hawkKey, err := DeriveHawkCredentials(sessionToken)
	if err != nil {
		t.Fatal(err)
	}
	userID := "test-" + tokenID[:16]
	stale := time.Now().Add(-24 * time.Hour)
	for _, row := range []any{
		&database.User{ID: userID, Email: "a@example.com", CreatedAt: stale},
		&database.Session{ID: hex.EncodeToString(sessionToken), TokenID: tokenID, HawkKey: hawkKey, UserID: userID, CreatedAt: stale, LastAccessAt: stale},
	} {
		if err := db.Create(row).Error; err != nil {
			t.Fatal(err)
		}
	}

	const baseURL = "https://auth.example.com"
	mux := http.NewServeMux()
	NewHandler(baseURL, nil, db, key, VAPIDConfig{}).RegisterRoutes(mux)

	request := func(method, path, authorization, body string) int {
		r := httptest.NewRequest(method, baseURL+path, strings.NewReader(body))
		r.Header.Set("Authorization", authorization)
		w := httptest.NewRecorder()
		mux.ServeHTTP(w, r)
		return w.Code
	}
	const tokenBody = `{"grant_type":"fxa-credentials","client_id":"c","scope":"profile"}`

	for _, path := range []string{"/auth/v1/account/attached_clients", "/auth/v1/account/devices", "/auth/v1/recovery_email/status"} {
		if code := request("GET", path, "Bearer fxs_"+tokenID, ""); code != http.StatusOK {
			t.Errorf("bearer %s: got %d", path, code)
		}
	}
	if code := request("POST", "/auth/v1/oauth/token", "Bearer fxs_"+tokenID, tokenBody); code != http.StatusOK {
		t.Errorf("bearer token request: got %d", code)
	}

	var session database.Session
	db.Where("token_id = ?", tokenID).First(&session)
	if !session.LastAccessAt.After(stale.Add(time.Hour)) {
		t.Error("last_access_at not updated")
	}

	for name, authorization := range map[string]string{
		"unknown id":        "Bearer fxs_" + strings.Repeat("0", 64),
		"empty id":          "Bearer fxs_",
		"raw session token": "Bearer fxs_" + hex.EncodeToString(sessionToken),
		"no prefix":         "Bearer " + tokenID,
		"wrong prefix":      "Bearer fxk_" + tokenID,
	} {
		if code := request("POST", "/auth/v1/oauth/token", authorization, tokenBody); code != http.StatusUnauthorized {
			t.Errorf("%s: got %d", name, code)
		}
	}

	// Older clients still use Hawk
	hawkAuth, err := hawk.NewClient(
		&hawk.Credential{ID: tokenID, Key: string(hawkKey), Alg: hawk.SHA256},
		&hawk.Option{TimeStamp: time.Now().Unix(), Nonce: "nonce"},
	).Header("GET", baseURL+":443/auth/v1/account/devices")
	if err != nil {
		t.Fatal(err)
	}
	if code := request("GET", "/auth/v1/account/devices", hawkAuth, ""); code != http.StatusOK {
		t.Errorf("hawk: got %d", code)
	}

	// Destroying a session revokes it, and only that one
	newSession := func() (string, []byte) {
		raw := make([]byte, 32)
		rand.Read(raw)
		id, hk, err := DeriveHawkCredentials(raw)
		if err != nil {
			t.Fatal(err)
		}
		if err := db.Create(&database.Session{ID: hex.EncodeToString(raw), TokenID: id, HawkKey: hk, UserID: userID, CreatedAt: time.Now(), LastAccessAt: time.Now()}).Error; err != nil {
			t.Fatal(err)
		}
		return id, hk
	}
	const destroy = "/auth/v1/session/destroy"
	hawkID, hk := newSession()
	destroyAuth, err := hawk.NewClient(
		&hawk.Credential{ID: hawkID, Key: string(hk), Alg: hawk.SHA256},
		&hawk.Option{TimeStamp: time.Now().Unix(), Nonce: "nonce2"},
	).Header("POST", baseURL+":443"+destroy)
	if err != nil {
		t.Fatal(err)
	}
	otherID, _ := newSession()

	for _, authorization := range []string{"", "Bearer " + tokenID, "Bearer fxs_", "Hawk garbage"} {
		if code := request("POST", destroy, authorization, ""); code != http.StatusUnauthorized {
			t.Errorf("destroy with %q: got %d", authorization, code)
		}
	}
	for name, authorization := range map[string]string{"bearer": "Bearer fxs_" + tokenID, "hawk": destroyAuth} {
		if code := request("POST", destroy, authorization, ""); code != http.StatusOK {
			t.Errorf("%s destroy: got %d", name, code)
		}
	}
	for _, id := range []string{tokenID, hawkID} {
		if code := request("GET", "/auth/v1/account/devices", "Bearer fxs_"+id, ""); code != http.StatusUnauthorized {
			t.Errorf("destroyed session: got %d", code)
		}
	}
	if code := request("GET", "/auth/v1/account/devices", "Bearer fxs_"+otherID, ""); code != http.StatusOK {
		t.Errorf("other session: got %d", code)
	}

	// Revoking a refresh token stops it working, and only that one
	newToken := func() string {
		raw := make([]byte, 32)
		rand.Read(raw)
		refresh := hex.EncodeToString(raw)
		if err := db.Create(&database.OAuthToken{AccessToken: "access-" + refresh, RefreshToken: refresh, UserID: userID, CreatedAt: time.Now(), ExpiresAt: time.Now().Add(time.Hour), LastUsedAt: now()}).Error; err != nil {
			t.Fatal(err)
		}
		return refresh
	}
	usable := func(refresh string) int {
		return request("GET", "/auth/v1/account/devices", "Bearer "+refresh, "")
	}
	revoke := func(path, contentType, body string) int {
		r := httptest.NewRequest("POST", baseURL+path, strings.NewReader(body))
		r.Header.Set("Content-Type", contentType)
		w := httptest.NewRecorder()
		mux.ServeHTTP(w, r)
		return w.Code
	}
	kept := newToken()
	for _, path := range []string{"/auth/v1/oauth/destroy", "/oauth/v1/destroy"} {
		for _, format := range [][3]string{
			{"application/json", `{"client_id":"c","token":"`, `"}`},
			{"application/json", `{"refresh_token":"`, `"}`},
			{"application/x-www-form-urlencoded", "token=", ""},
		} {
			refresh := newToken()
			if code := usable(refresh); code != http.StatusOK {
				t.Fatalf("new token: got %d", code)
			}
			if code := revoke(path, format[0], format[1]+refresh+format[2]); code != http.StatusOK {
				t.Errorf("revoke %s %v: got %d", path, format, code)
			}
			if code := usable(refresh); code != http.StatusUnauthorized {
				t.Errorf("revoked %s %v: got %d", path, format, code)
			}
		}
	}

	// An access token must not take its refresh token with it
	for _, token := range []string{"access-" + kept, "unknown"} {
		if code := revoke("/auth/v1/oauth/destroy", "application/json", `{"token":"`+token+`"}`); code != http.StatusOK {
			t.Errorf("revoke %q: got %d", token[:6], code)
		}
	}
	for _, body := range []string{"", "{}", "not json"} {
		if code := revoke("/auth/v1/oauth/destroy", "application/json", body); code != http.StatusBadRequest {
			t.Errorf("revoke body %q: got %d", body, code)
		}
	}
	if code := usable(kept); code != http.StatusOK {
		t.Errorf("unrevoked token: got %d", code)
	}
}
