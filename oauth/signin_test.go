package oauth

import (
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/pbkdf2"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"html"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"

	"github.com/ahyattdev/minimal-fxa-server/auth"
	"github.com/ahyattdev/minimal-fxa-server/database"
	"gorm.io/gorm"
)

type fakeProvider struct{ user auth.User }

func (p fakeProvider) Type() string { return "local" }
func (p fakeProvider) Authenticate(context.Context, string, string) (*auth.User, error) {
	return &p.user, nil
}
func (p fakeProvider) HandleLogin(http.ResponseWriter, *http.Request) {}
func (p fakeProvider) HandleCallback(http.ResponseWriter, *http.Request) (*auth.User, error) {
	return &p.user, nil
}
func (p fakeProvider) GetUserByID(context.Context, string) (*auth.User, error) { return &p.user, nil }

// firefox is the parts of a signing in browser that the server interacts with
type firefox struct {
	t        *testing.T
	mux      *http.ServeMux
	store    *gorm.DB
	userID   string
	key      *ecdh.PrivateKey
	verifier string
}

type signinConfig struct {
	Token         string
	Setup, Unlock *keyParams
}

func newFirefox(t *testing.T) *firefox {
	uri := os.Getenv("TEST_DATABASE_URI")
	if uri == "" {
		t.Skip("TEST_DATABASE_URI not set")
	}
	db, err := database.Connect(uri)
	if err != nil {
		t.Fatal(err)
	}
	signingKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	key, _ := ecdh.P256().GenerateKey(rand.Reader)
	userID := generateHexString(32)
	mux := http.NewServeMux()
	NewHandler("https://auth.example.com", fakeProvider{auth.User{ID: userID, Email: "a@example.com", Verified: true}},
		db, signingKey, VAPIDConfig{}).RegisterRoutes(mux)
	return &firefox{t: t, mux: mux, store: db, userID: userID, key: key, verifier: generateHexString(64)}
}

func (f *firefox) db() *gorm.DB { return f.store }

func (f *firefox) do(method, path, contentType, authorization, body string) (int, []byte) {
	r := httptest.NewRequest(method, path, strings.NewReader(body))
	r.Header.Set("Content-Type", contentType)
	r.Header.Set("Authorization", authorization)
	w := httptest.NewRecorder()
	f.mux.ServeHTTP(w, r)
	return w.Code, w.Body.Bytes()
}

// authenticate logs in and returns the passphrase page
func (f *firefox) authenticate() string {
	pub := f.key.PublicKey().Bytes()
	jwk, _ := json.Marshal(map[string]string{"kty": "EC", "crv": "P-256", "x": base64URLEncode(pub[1:33]), "y": base64URLEncode(pub[33:])})
	sum := sha256.Sum256([]byte(f.verifier))
	form := url.Values{"email": {"a@example.com"}, "password": {"p"}, "client_id": {"client"}, "state": {"st"},
		"keys_jwk": {base64URLEncode(jwk)}, "code_challenge": {base64URLEncode(sum[:])}, "code_challenge_method": {"S256"}}
	code, page := f.do("POST", "/authorization", "application/x-www-form-urlencoded", "", form.Encode())
	if code != http.StatusOK {
		f.t.Fatalf("authenticate: %d %s", code, page)
	}
	return string(page)
}

func (f *firefox) config() (config signinConfig) {
	match := regexp.MustCompile(`data-config="([^"]*)"`).FindStringSubmatch(f.authenticate())
	if match == nil {
		f.t.Fatal("no config in page")
	}
	if err := json.Unmarshal([]byte(html.UnescapeString(match[1])), &config); err != nil {
		f.t.Fatal(err)
	}
	return config
}

func (f *firefox) submit(token, mode, fingerprint string) (int, map[string]any) {
	body, _ := json.Marshal(keysRequest{Token: token, Mode: mode, Fingerprint: base64URLEncode([]byte(fingerprint)), KeysJWE: "a..b.c.d"})
	code, res := f.do("POST", "/signin/keys", "application/json", "", string(body))
	var out map[string]any
	json.Unmarshal(res, &out)
	return code, out
}

func (f *firefox) redeem(code any) (int, map[string]any) {
	body, _ := json.Marshal(map[string]any{"grant_type": "authorization_code", "code": code, "client_id": "client", "code_verifier": f.verifier})
	status, res := f.do("POST", "/auth/v1/oauth/token", "application/json", "", string(body))
	var out map[string]any
	json.Unmarshal(res, &out)
	return status, out
}

func TestSigninKeyStep(t *testing.T) {
	f := newFirefox(t)
	db := f.db()
	count := func(model any) (n int64) {
		db.Model(model).Where("user_id = ?", f.userID).Count(&n)
		return n
	}
	const right, wrong = "fingerprint-0001", "fingerprint-0002"

	first := f.config()
	if first.Unlock != nil || first.Setup.Salt == "" || first.Setup.Iterations != keyIterations {
		t.Fatalf("new user config: %+v", first)
	}
	// Authenticating alone grants nothing
	if count(&database.Session{}) != 0 || count(&database.AuthCode{}) != 0 {
		t.Fatal("credentials issued before the passphrase")
	}
	stale := f.config()

	code, res := f.submit(first.Token, "set", right)
	if code != http.StatusOK || res["sessionToken"] == "" {
		t.Fatalf("set: %d %v", code, res)
	}
	if code, _ := f.submit(first.Token, "set", right); code != http.StatusUnauthorized {
		t.Errorf("reused page: %d", code)
	}
	if status, tokens := f.redeem(res["code"]); status != http.StatusOK || tokens["keys_jwe"] != "a..b.c.d" {
		t.Errorf("redeem: %d %v", status, tokens)
	}
	// A page loaded before setup must not replace the passphrase
	if code, _ := f.submit(stale.Token, "set", wrong); code != http.StatusConflict {
		t.Errorf("stale setup page: %d", code)
	}

	second := f.config()
	if second.Unlock == nil || second.Unlock.Salt != first.Setup.Salt || second.Unlock.KeysChangedAt != first.Setup.KeysChangedAt {
		t.Fatalf("unlock config: %+v", second.Unlock)
	}
	if code, res := f.submit(second.Token, "unlock", wrong); code != http.StatusBadRequest || res["error"] != "wrong_passphrase" {
		t.Errorf("wrong passphrase: %d %v", code, res)
	}
	code, res = f.submit(second.Token, "unlock", right)
	if code != http.StatusOK {
		t.Fatalf("unlock: %d %v", code, res)
	}

	// A device signs in, then the passphrase is reset
	tokenID, _, _ := DeriveHawkCredentialsFromHex(res["sessionToken"].(string))
	session := "Bearer fxs_" + tokenID
	if code, _ := f.do("POST", "/auth/v1/account/device", "application/json", session, `{"name":"d"}`); code != http.StatusOK {
		t.Fatalf("register: %d", code)
	}
	reset := f.config()
	if reset.Setup.KeysChangedAt <= first.Setup.KeysChangedAt {
		t.Errorf("key timestamp did not advance: %d", reset.Setup.KeysChangedAt)
	}
	if code, res := f.submit(reset.Token, "set", wrong); code != http.StatusOK {
		t.Fatalf("reset: %d %v", code, res)
	}
	if code, _ := f.do("GET", "/auth/v1/account/devices", "", session, ""); code != http.StatusUnauthorized {
		t.Errorf("old session still works: %d", code)
	}
	if s, d, tok := count(&database.Session{}), count(&database.Device{}), count(&database.OAuthToken{}); s != 1 || d != 0 || tok != 0 {
		t.Errorf("after reset: %d sessions, %d devices, %d tokens", s, d, tok)
	}

	// Other sites cannot post plain forms, and junk is rejected
	for _, c := range [][2]string{{"text/plain", `{}`}, {"application/json", `{}`}, {"application/json", "junk"}} {
		if code, _ := f.do("POST", "/signin/keys", c[0], "", c[1]); code != http.StatusBadRequest {
			t.Errorf("%v: %d", c, code)
		}
	}
}

// A browser runs nothing whose hash is not in the policy
func TestPagesMatchTheirCSP(t *testing.T) {
	f := newFirefox(t)
	signin := httptest.NewRecorder()
	r := httptest.NewRequest("GET", "/oidc/callback", nil)
	r.AddCookie(&http.Cookie{Name: "fxa_oauth_params", Value: base64URLEncode([]byte("keys_jwk=a<'\"&"))})
	f.mux.ServeHTTP(signin, r)
	settings := httptest.NewRecorder()
	f.mux.ServeHTTP(settings, httptest.NewRequest("GET", "/settings", nil))

	for name, w := range map[string]*httptest.ResponseRecorder{"signin": signin, "settings": settings} {
		page, csp := w.Body.String(), w.Header().Get("Content-Security-Policy")
		for _, tag := range []string{"script", "style"} {
			if !strings.Contains(csp, tag+"-src "+inlineHash(page, tag)) {
				t.Errorf("%s: served %s does not match the policy", name, tag)
			}
		}
	}
}

// decryptJWE follows RFC 7518 ECDH-ES with A256GCM, as Firefox does
func decryptJWE(t *testing.T, key *ecdh.PrivateKey, jwe string) []byte {
	parts := strings.Split(jwe, ".")
	decode := func(s string) []byte {
		b, err := base64URLDecode(s)
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	var header struct{ Epk struct{ X, Y string } }
	json.Unmarshal(decode(parts[0]), &header)
	theirs, err := ecdh.P256().NewPublicKey(append(append([]byte{4}, decode(header.Epk.X)...), decode(header.Epk.Y)...))
	if err != nil {
		t.Fatal(err)
	}
	shared, err := key.ECDH(theirs)
	if err != nil {
		t.Fatal(err)
	}
	u32 := func(n int) []byte { return binary.BigEndian.AppendUint32(nil, uint32(n)) }
	derived := sha256.Sum256(bytes.Join([][]byte{u32(1), shared, u32(7), []byte("A256GCM"), u32(0), u32(0), u32(256)}, nil))
	block, _ := aes.NewCipher(derived[:])
	gcm, _ := cipher.NewGCM(block)
	plaintext, err := gcm.Open(nil, decode(parts[2]), append(decode(parts[3]), decode(parts[4])...), []byte(parts[0]))
	if err != nil {
		t.Fatal(err)
	}
	return plaintext
}

// TestSigninPage runs the real page script. It needs node.
func TestSigninPage(t *testing.T) {
	node, err := exec.LookPath("node")
	if err != nil {
		t.Skip("node not installed")
	}
	f := newFirefox(t)
	server := httptest.NewServer(f.mux)
	defer server.Close()

	run := func(passphrase string, args ...string) (result struct {
		Error, Status string
		Sent          []struct {
			Command string
			Data    map[string]any
		}
	}) {
		page := filepath.Join(t.TempDir(), "page.html")
		if err := os.WriteFile(page, []byte(f.authenticate()), 0600); err != nil {
			t.Fatal(err)
		}
		out, err := exec.Command(node, append([]string{"testdata/signin.js", page, server.URL, passphrase}, args...)...).CombinedOutput()
		if err != nil {
			t.Fatal(err, string(out))
		}
		if err := json.Unmarshal(out, &result); err != nil {
			t.Fatal(err, string(out))
		}
		return result
	}

	// Signs in and returns the sync key as Firefox would see it
	key := func(passphrase string, args ...string) string {
		result := run(passphrase, args...)
		if len(result.Sent) != 2 || result.Sent[1].Command != "fxaccounts:oauth_login" {
			t.Fatalf("messages to Firefox: %+v", result)
		}
		_, tokens := f.redeem(result.Sent[1].Data["code"])
		var keys map[string]struct{ K, Kid, Scope, Kty string }
		if err := json.Unmarshal(decryptJWE(t, f.key, tokens["keys_jwe"].(string)), &keys); err != nil {
			t.Fatal(err)
		}
		got := keys["https://identity.mozilla.com/apps/oldsync"]

		var user database.User
		f.db().Where("id = ?", f.userID).Take(&user)
		want, _ := pbkdf2.Key(sha256.New, passphrase, []byte("minimal-fxa-sync-v1:"+user.KeySalt), keyIterations, 64)
		fingerprint := sha256.Sum256(want)
		if got.K != base64URLEncode(want) || got.Kty != "oct" ||
			got.Kid != strconv.FormatInt(user.KeysChangedAt, 10)+"-"+base64URLEncode(fingerprint[:16]) {
			t.Fatalf("unexpected key: %+v", got)
		}
		return got.K
	}

	const passphrase = "correct horse battery staple"
	first := key(passphrase)
	if second := key(passphrase); second != first {
		t.Error("another device derived a different key")
	}
	if result := run("not the passphrase"); result.Error != "Wrong passphrase." || len(result.Sent) != 0 {
		t.Errorf("wrong passphrase: %+v", result)
	}
	if key("a replacement passphrase", "reset") == first {
		t.Error("reset kept the key")
	}
}

func TestSigninKeyStepAfterOIDC(t *testing.T) {
	f := newFirefox(t)
	params := url.Values{"client_id": {"client"}, "state": {"st"}, "keys_jwk": {"abc"}}
	callback := func(query string) *httptest.ResponseRecorder {
		r := httptest.NewRequest("GET", "/oidc/callback", nil)
		r.AddCookie(&http.Cookie{Name: "fxa_oauth_params", Value: base64URLEncode([]byte(query))})
		w := httptest.NewRecorder()
		f.mux.ServeHTTP(w, r)
		return w
	}

	w := callback(params.Encode())
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), "data-config=") ||
		!strings.Contains(w.Header().Get("Content-Security-Policy"), "script-src 'sha256-") {
		t.Fatalf("callback: %d %s", w.Code, w.Body.String())
	}
	var sessions int64
	f.db().Model(&database.Session{}).Where("user_id = ?", f.userID).Count(&sessions)
	if sessions != 0 {
		t.Error("session issued before the passphrase")
	}
	if w := callback("client_id=client"); w.Code != http.StatusBadRequest {
		t.Errorf("without keys_jwk: %d", w.Code)
	}
}
