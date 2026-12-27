package oauth

import (
	"crypto/ecdh"
	"crypto/rand"
	"crypto/rsa"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/SherClockHolmes/webpush-go"
	"github.com/ahyattdev/minimal-fxa-server/database"
)

// Needs a disposable Postgres database in TEST_DATABASE_URI
func TestDeviceCommands(t *testing.T) {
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
	vapidPrivate, vapidPublic, err := webpush.GenerateVAPIDKeys()
	if err != nil {
		t.Fatal(err)
	}
	mux := http.NewServeMux()
	NewHandler("https://auth.example.com", nil, db, key, VAPIDConfig{PrivateKey: vapidPrivate, PublicKey: vapidPublic, Subscriber: "a@example.com"}).RegisterRoutes(mux)

	pushes := 0
	push := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		pushes++
		w.WriteHeader(http.StatusCreated)
	}))
	defer push.Close()

	random := func() string {
		b := make([]byte, 32)
		rand.Read(b)
		return hex.EncodeToString(b)
	}
	newSession := func(userID string) string {
		raw := random()
		id, hawkKey, err := DeriveHawkCredentialsFromHex(raw)
		if err != nil {
			t.Fatal(err)
		}
		if err := db.Create(&database.Session{ID: raw, TokenID: id, HawkKey: hawkKey, UserID: userID, LastAccessAt: time.Now()}).Error; err != nil {
			t.Fatal(err)
		}
		return "Bearer fxs_" + id
	}
	call := func(method, path, authorization, body string, out any) int {
		r := httptest.NewRequest(method, path, strings.NewReader(body))
		r.Header.Set("Authorization", authorization)
		w := httptest.NewRecorder()
		mux.ServeHTTP(w, r)
		if out != nil {
			json.Unmarshal(w.Body.Bytes(), out)
		}
		return w.Code
	}

	browserKey, _ := ecdh.P256().GenerateKey(rand.Reader)
	p256dh := base64.RawURLEncoding.EncodeToString(browserKey.PublicKey().Bytes())
	register := func(authorization, extra string) string {
		var d struct{ ID string }
		if code := call("POST", "/auth/v1/account/device", authorization, `{"name":"d","type":"desktop"`+extra+`}`, &d); code != http.StatusOK {
			t.Fatalf("register: %d", code)
		}
		return d.ID
	}

	user := random()[:32]
	sender, receiver := newSession(user), newSession(user)
	senderID := register(sender, "")
	receiverID := register(receiver, `,"availableCommands":{"open-uri":"keys"},"pushCallback":"`+push.URL+`","pushPublicKey":"`+p256dh+`","pushAuthKey":"AAAAAAAAAAAAAAAAAAAAAA"`)

	// The sender sees what the receiver accepts, even after a partial update
	register(receiver, "")
	var devices []struct {
		ID                string
		AvailableCommands map[string]string
	}
	call("GET", "/auth/v1/account/devices", sender, "", &devices)
	for _, d := range devices {
		if d.AvailableCommands == nil || (d.ID == receiverID) != (d.AvailableCommands["open-uri"] == "keys") {
			t.Errorf("availableCommands: %+v", d)
		}
	}

	invoke := func(authorization, target string) (int, uint64) {
		var res struct {
			Enqueued, Notified bool
			Index              uint64
		}
		code := call("POST", "/auth/v1/account/devices/invoke_command", authorization,
			`{"target":"`+target+`","command":"open-uri","payload":{"encrypted":"x"}}`, &res)
		if code == http.StatusOK && (!res.Enqueued || res.Notified != (target == receiverID)) {
			t.Errorf("invoke: %+v", res)
		}
		return code, res.Index
	}
	code, first := invoke(sender, receiverID)
	_, second := invoke(sender, receiverID)
	if code != http.StatusOK || second <= first || pushes != 2 {
		t.Fatalf("invoke: %d %d %d, %d pushes", code, first, second, pushes)
	}

	type page struct {
		Index    uint64
		Last     bool
		Messages []struct {
			Index uint64
			Data  struct {
				Command, Sender string
				Payload         map[string]string
			}
		}
	}
	fetch := func(authorization, query string) page {
		var p page
		if code := call("GET", "/auth/v1/account/device/commands?"+query, authorization, "", &p); code != http.StatusOK {
			t.Fatalf("fetch: %d", code)
		}
		return p
	}
	p := fetch(receiver, "limit=1")
	if len(p.Messages) != 1 || p.Last || p.Index != first || p.Messages[0].Data.Sender != senderID ||
		p.Messages[0].Data.Command != "open-uri" || p.Messages[0].Data.Payload["encrypted"] != "x" {
		t.Errorf("first page: %+v", p)
	}
	p = fetch(receiver, "index="+strconv.FormatUint(first+1, 10))
	if len(p.Messages) != 1 || !p.Last || p.Index != second {
		t.Errorf("second page: %+v", p)
	}
	if p := fetch(sender, ""); len(p.Messages) != 0 {
		t.Errorf("sender reads receiver queue: %+v", p)
	}

	stranger := newSession(random()[:32])
	if code, _ := invoke(stranger, receiverID); code != http.StatusBadRequest {
		t.Errorf("other user's device: %d", code)
	}
	if code := call("GET", "/auth/v1/account/device/commands", "", "", nil); code != http.StatusUnauthorized {
		t.Errorf("unauthenticated fetch: %d", code)
	}

	// Signing out drops the queue with the device
	call("POST", "/auth/v1/session/destroy", receiver, "", nil)
	var n int64
	db.Model(&database.DeviceCommand{}).Where("device_id = ?", receiverID).Count(&n)
	if n != 0 {
		t.Errorf("%d commands left", n)
	}
}
