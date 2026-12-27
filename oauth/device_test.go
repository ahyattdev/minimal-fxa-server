package oauth

import (
	"crypto/rand"
	"crypto/rsa"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/ahyattdev/minimal-fxa-server/database"
	"github.com/hiyosi/hawk"
)

// Needs a disposable Postgres database in TEST_DATABASE_URI
func TestDeviceRegistration(t *testing.T) {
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
	const baseURL = "https://auth.example.com"
	mux := http.NewServeMux()
	NewHandler(baseURL, nil, db, key, VAPIDConfig{}).RegisterRoutes(mux)

	random := func() string {
		b := make([]byte, 32)
		rand.Read(b)
		return hex.EncodeToString(b)
	}
	userID := random()[:32]
	newSession := func() (string, []byte) {
		raw := random()
		id, hawkKey, err := DeriveHawkCredentialsFromHex(raw)
		if err != nil {
			t.Fatal(err)
		}
		if err := db.Create(&database.Session{ID: raw, TokenID: id, HawkKey: hawkKey, UserID: userID, LastAccessAt: time.Now()}).Error; err != nil {
			t.Fatal(err)
		}
		return id, hawkKey
	}

	type device struct {
		ID, Name, Type  string
		PushCallback    *string
		IsCurrentDevice bool
		Errno           int
	}
	call := func(method, path, authorization, body string) (int, []byte) {
		r := httptest.NewRequest(method, baseURL+path, strings.NewReader(body))
		r.Header.Set("Authorization", authorization)
		w := httptest.NewRecorder()
		mux.ServeHTTP(w, r)
		return w.Code, w.Body.Bytes()
	}
	register := func(authorization, body string) (int, device) {
		code, res := call("POST", "/auth/v1/account/device", authorization, body)
		var d device
		json.Unmarshal(res, &d)
		return code, d
	}
	devices := func(authorization string) []device {
		_, res := call("GET", "/auth/v1/account/devices", authorization, "")
		var d []device
		if err := json.Unmarshal(res, &d); err != nil {
			t.Fatal(err, string(res))
		}
		return d
	}
	count := func() int64 {
		var n int64
		db.Model(&database.Device{}).Where("user_id = ?", userID).Count(&n)
		return n
	}

	sessionID, _ := newSession()
	auth := "Bearer fxs_" + sessionID

	// Concurrent first registrations make a single device
	var wg sync.WaitGroup
	for range 8 {
		wg.Go(func() { register(auth, `{"name":"laptop","type":"desktop","pushCallback":"https://push/1"}`) })
	}
	wg.Wait()
	if n := count(); n != 1 {
		t.Fatalf("concurrent registration: %d devices", n)
	}
	first := devices(auth)[0]
	if !first.IsCurrentDevice {
		t.Error("not marked as current device")
	}

	// Updates by id keep fields that were not sent
	code, d := register(auth, `{"id":"`+first.ID+`","name":"renamed"}`)
	if code != http.StatusOK || d.ID != first.ID || d.Name != "renamed" || d.Type != "desktop" || d.PushCallback == nil {
		t.Errorf("update: %d %+v", code, d)
	}
	if code, d := register(auth, `{"id":"nope","name":"x"}`); code != http.StatusBadRequest || d.Errno != 123 {
		t.Errorf("unknown id: %d %+v", code, d)
	}

	// A session that predates linking is linked by its first update
	legacyID, legacyKey := newSession()
	db.Create(&database.Device{ID: "legacy" + userID, UserID: userID, Name: "old", Type: "desktop"})
	hawkAuth, err := hawk.NewClient(
		&hawk.Credential{ID: legacyID, Key: string(legacyKey), Alg: hawk.SHA256},
		&hawk.Option{TimeStamp: time.Now().Unix(), Nonce: "n"},
	).Header("POST", baseURL+":443/auth/v1/account/device")
	if err != nil {
		t.Fatal(err)
	}
	if code, d := register(hawkAuth, `{"id":"legacy`+userID+`"}`); code != http.StatusOK || d.Name != "old" {
		t.Errorf("hawk update: %d %+v", code, d)
	}
	for _, d := range devices("Bearer fxs_" + legacyID) {
		if d.IsCurrentDevice != (d.ID == "legacy"+userID) {
			t.Errorf("wrong current device: %+v", d)
		}
	}

	// Refresh token clients (mobile) reuse their device too
	refresh := random()
	db.Create(&database.OAuthToken{AccessToken: "a" + refresh, RefreshToken: refresh, UserID: userID, ExpiresAt: time.Now().Add(time.Hour), LastUsedAt: now()})
	_, m1 := register("Bearer "+refresh, `{"name":"phone","type":"mobile"}`)
	_, m2 := register("Bearer "+refresh, `{"name":"phone","type":"mobile"}`)
	if m1.ID == "" || m1.ID != m2.ID || count() != 3 {
		t.Errorf("refresh token registration: %q %q, %d devices", m1.ID, m2.ID, count())
	}

	// Signing out removes the device
	call("POST", "/auth/v1/session/destroy", auth, "")
	call("POST", "/auth/v1/oauth/destroy", "", `{"token":"`+refresh+`"}`)
	if n := count(); n != 1 {
		t.Errorf("after sign out: %d devices", n)
	}

	// A device shared with another session survives
	otherID, _ := newSession()
	register("Bearer fxs_"+otherID, `{"id":"legacy`+userID+`"}`)
	call("POST", "/auth/v1/session/destroy", "Bearer fxs_"+legacyID, "")
	if n := count(); n != 1 {
		t.Errorf("shared device: %d devices", n)
	}
}
