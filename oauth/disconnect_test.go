package oauth

import (
	"encoding/json"
	"net/http"
	"testing"
	"time"

	"github.com/ahyattdev/minimal-fxa-server/database"
)

// signIn completes a sign-in and returns the session and refresh token
func (f *firefox) signIn() (session, refresh, access string) {
	config := f.config()
	mode := "set"
	if config.Unlock != nil {
		mode = "unlock"
	}
	code, res := f.submit(config.Token, mode, "fingerprint-0001")
	if code != http.StatusOK {
		f.t.Fatalf("sign in: %d %v", code, res)
	}
	tokenID, _, _ := DeriveHawkCredentialsFromHex(res["sessionToken"].(string))
	_, tokens := f.redeem(res["code"])
	return "Bearer fxs_" + tokenID, tokens["refresh_token"].(string), "Bearer " + tokens["access_token"].(string)
}

func (f *firefox) register(authorization string) string {
	code, res := f.do("POST", "/auth/v1/account/device", "application/json", authorization, `{"name":"d"}`)
	var d struct{ ID string }
	json.Unmarshal(res, &d)
	if code != http.StatusOK {
		f.t.Fatalf("register: %d %s", code, res)
	}
	return d.ID
}

func (f *firefox) get(authorization string) int {
	code, _ := f.do("GET", "/auth/v1/account/devices", "", authorization, "")
	return code
}

func (f *firefox) grant(authorization, body string) (int, map[string]any) {
	code, res := f.do("POST", "/auth/v1/oauth/token", "application/json", authorization, body)
	var out map[string]any
	json.Unmarshal(res, &out)
	return code, out
}

func (f *firefox) destroy(authorization, deviceID string) int {
	code, _ := f.do("POST", "/auth/v1/account/device/destroy", "application/json", authorization, `{"id":"`+deviceID+`"}`)
	return code
}

func TestSignOutDevice(t *testing.T) {
	f := newFirefox(t)
	refreshGrant := func(refresh string) int {
		code, _ := f.grant("", `{"grant_type":"refresh_token","refresh_token":"`+refresh+`"}`)
		return code
	}

	desktop, _, _ := f.signIn()
	desktopID := f.register(desktop)
	// A phone registers with its refresh token, but also holds a session
	phoneSession, phoneRefresh, phoneAccess := f.signIn()
	phoneID := f.register("Bearer " + phoneRefresh)

	other := newFirefox(t)
	stranger, _, _ := other.signIn()
	if code := other.destroy(stranger, phoneID); code != http.StatusBadRequest {
		t.Errorf("other user's device: %d", code)
	}
	if code := f.destroy("", phoneID); code != http.StatusUnauthorized {
		t.Errorf("unauthenticated: %d", code)
	}

	// Only sessions can mint tokens
	const mint = `{"grant_type":"fxa-credentials","client_id":"c","ttl":99999999}`
	for _, authorization := range []string{phoneAccess, "Bearer " + phoneRefresh} {
		if code, _ := f.grant(authorization, mint); code != http.StatusUnauthorized {
			t.Errorf("minted from a token: %d", code)
		}
	}
	if code, res := f.grant(desktop, mint); code != http.StatusOK || res["expires_in"] != float64(3600) {
		t.Errorf("mint: %d %v", code, res)
	}

	if code := f.destroy(desktop, phoneID); code != http.StatusOK {
		t.Fatalf("destroy: %d", code)
	}
	for name, code := range map[string]int{"session": f.get(phoneSession), "refresh token": f.get("Bearer " + phoneRefresh)} {
		if code != http.StatusUnauthorized {
			t.Errorf("phone %s still works: %d", name, code)
		}
	}
	if code := refreshGrant(phoneRefresh); code != http.StatusBadRequest {
		t.Errorf("phone can still refresh: %d", code)
	}
	var devices []struct{ ID string }
	_, res := f.do("GET", "/auth/v1/account/devices", "", desktop, "")
	json.Unmarshal(res, &devices)
	if len(devices) != 1 || devices[0].ID != desktopID {
		t.Errorf("devices left: %v", devices)
	}

	// The browser signing out revokes its own session
	if code := f.destroy(desktop, desktopID); code != http.StatusOK || f.get(desktop) != http.StatusUnauthorized {
		t.Errorf("desktop: %d", code)
	}
}

func TestRefreshTokenIdleExpiry(t *testing.T) {
	f := newFirefox(t)
	_, refresh, _ := f.signIn()
	id := f.register("Bearer " + refresh)

	age := func(d time.Duration) {
		// The access token has long expired either way
		f.db().Model(&database.OAuthToken{}).Where("refresh_token = ?", refresh).
			Updates(map[string]any{"last_used_at": time.Now().Add(-d), "expires_at": time.Now().Add(-d)})
	}
	const day = 24 * time.Hour
	grant := `{"grant_type":"refresh_token","refresh_token":"` + refresh + `"}`

	age(29 * day)
	database.Cleanup(f.db())
	if code := f.get("Bearer " + refresh); code != http.StatusOK {
		t.Fatalf("idle 29 days: %d", code)
	}
	var token database.OAuthToken
	f.db().Where("refresh_token = ?", refresh).Take(&token)
	if time.Since(*token.LastUsedAt) > time.Minute {
		t.Error("use did not renew the token")
	}
	age(29 * day)
	if code, _ := f.grant("", grant); code != http.StatusOK {
		t.Errorf("refresh after 29 days: %d", code)
	}

	age(31 * day)
	if code := f.get("Bearer " + refresh); code != http.StatusUnauthorized {
		t.Errorf("idle 31 days: %d", code)
	}
	if code, _ := f.grant("", grant); code != http.StatusBadRequest {
		t.Errorf("refresh after 31 days: %d", code)
	}
	database.Cleanup(f.db())
	var n int64
	f.db().Model(&database.Device{}).Where("id = ?", id).Count(&n)
	if n != 0 {
		t.Error("device outlived its token")
	}
}
