package oauth

// The second half of signing in. The sync key is derived from a passphrase in
// the browser and reaches the server only encrypted for Firefox. Nothing is
// issued until that step succeeds.

import (
	"crypto/subtle"
	_ "embed"
	"encoding/json"
	"errors"
	"html"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/ahyattdev/minimal-fxa-server/auth"
	"github.com/ahyattdev/minimal-fxa-server/database"
	"gorm.io/gorm"
	"gorm.io/gorm/clause"
)

const (
	keyIterations   = 600_000 // PBKDF2-SHA256
	keySaltBytes    = 16
	fingerprintLen  = 16
	maxKeysRequest  = 16 * 1024
	pendingLoginTTL = 10 * time.Minute
)

//go:embed signin.html
var signinHTML string

// signinConfigSlot is replaced with the configuration of a sign-in. The page is
// not run through html/template, which rewrites scripts and so breaks their
// hashes in the Content-Security-Policy.
const signinConfigSlot = "{{config}}"

var (
	signinCSP = pageCSP(signinHTML)

	errExpired         = errors.New("expired")
	errConflict        = errors.New("conflict")
	errWrongPassphrase = errors.New("wrong_passphrase")
)

type keyParams struct {
	Salt          string `json:"salt"`
	Iterations    int    `json:"iterations"`
	KeysChangedAt int64  `json:"keysChangedAt"`
}

// startKeyStep records an authenticated sign-in and asks for the passphrase
func (h *Handler) startKeyStep(w http.ResponseWriter, user *auth.User, email string, params url.Values) {
	if params.Get("keys_jwk") == "" {
		http.Error(w, "Start signing in from Firefox", http.StatusBadRequest)
		return
	}

	var existing database.User
	err := h.db.Where("id = ?", user.ID).Take(&existing).Error
	if err != nil && !errors.Is(err, gorm.ErrRecordNotFound) {
		slog.Error("Failed to look up user", "error", err)
		http.Error(w, "Internal server error", http.StatusInternalServerError)
		return
	}

	pending := &database.PendingLogin{
		ID:                  generateHexString(64),
		UserID:              user.ID,
		Email:               email,
		AccountEmail:        user.Email,
		Verified:            user.Verified,
		ClientID:            params.Get("client_id"),
		State:               params.Get("state"),
		CodeChallenge:       params.Get("code_challenge"),
		CodeChallengeMethod: params.Get("code_challenge_method"),
		NewSalt:             generateRandomString(keySaltBytes * 4 / 3),
		// The sync server only accepts a new key with a newer timestamp
		NewKeysChangedAt: max(time.Now().Unix(), existing.KeysChangedAt+1),
		ExpiresAt:        time.Now().Add(pendingLoginTTL),
	}
	config := map[string]any{
		"token":   pending.ID,
		"uid":     user.ID,
		"email":   user.Email,
		"keysJwk": params.Get("keys_jwk"),
		"setup":   keyParams{pending.NewSalt, keyIterations, pending.NewKeysChangedAt},
	}
	if existing.KeyFingerprint != "" {
		pending.ReplacesKeys = existing.KeysChangedAt
		config["unlock"] = keyParams{existing.KeySalt, existing.KeyIterations, existing.KeysChangedAt}
	}
	if err := h.db.Create(pending).Error; err != nil {
		slog.Error("Failed to store pending sign-in", "error", err)
		http.Error(w, "Internal server error", http.StatusInternalServerError)
		return
	}

	configJSON, _ := json.Marshal(config)
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Content-Security-Policy", signinCSP)
	w.Header().Set("Referrer-Policy", "no-referrer")
	w.Header().Set("Cache-Control", "no-store")
	io.WriteString(w, strings.Replace(signinHTML, signinConfigSlot, html.EscapeString(string(configJSON)), 1))
}

type keysRequest struct {
	Token       string `json:"token"`
	Mode        string `json:"mode"` // "unlock" or "set"
	Fingerprint string `json:"fingerprint"`
	KeysJWE     string `json:"keys_jwe"`
}

func (h *Handler) handleSigninKeys(w http.ResponseWriter, r *http.Request) {
	reply := func(status int, body any) {
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Cache-Control", "no-store")
		w.WriteHeader(status)
		json.NewEncoder(w).Encode(body)
	}

	var req keysRequest
	r.Body = http.MaxBytesReader(w, r.Body, maxKeysRequest)
	// Requiring JSON keeps other sites from posting here without a preflight
	if !strings.HasPrefix(r.Header.Get("Content-Type"), "application/json") ||
		json.NewDecoder(r.Body).Decode(&req) != nil || !req.valid() {
		reply(http.StatusBadRequest, map[string]string{"error": "invalid_request"})
		return
	}

	var result map[string]any
	err := h.db.Transaction(func(tx *gorm.DB) error {
		var err error
		result, err = h.completeSignin(tx, req)
		return err
	})
	switch {
	case errors.Is(err, errExpired):
		reply(http.StatusUnauthorized, map[string]string{"error": err.Error()})
	case errors.Is(err, errConflict):
		reply(http.StatusConflict, map[string]string{"error": err.Error()})
	case errors.Is(err, errWrongPassphrase):
		reply(http.StatusBadRequest, map[string]string{"error": err.Error()})
	case err != nil:
		slog.Error("Failed to complete sign-in", "error", err)
		reply(http.StatusInternalServerError, map[string]string{"error": "internal"})
	default:
		reply(http.StatusOK, result)
	}
}

func (r keysRequest) valid() bool {
	fingerprint, err := base64URLDecode(r.Fingerprint)
	return err == nil && len(fingerprint) == fingerprintLen &&
		(r.Mode == "unlock" || r.Mode == "set") &&
		strings.Count(r.KeysJWE, ".") == 4
}

func (h *Handler) completeSignin(tx *gorm.DB, req keysRequest) (map[string]any, error) {
	lock := clause.Locking{Strength: "UPDATE"}

	var pending database.PendingLogin
	err := tx.Clauses(lock).Where("id = ? AND expires_at > ?", req.Token, time.Now()).Take(&pending).Error
	if errors.Is(err, gorm.ErrRecordNotFound) {
		return nil, errExpired
	} else if err != nil {
		return nil, err
	}

	var user database.User
	err = tx.Clauses(lock).Where("id = ?", pending.UserID).Take(&user).Error
	isNew := errors.Is(err, gorm.ErrRecordNotFound)
	if err != nil && !isNew {
		return nil, err
	}

	switch req.Mode {
	case "unlock":
		// Only a check against typos, the server cannot verify the key itself
		if user.KeyFingerprint == "" || user.KeysChangedAt != pending.ReplacesKeys {
			return nil, errConflict
		}
		if subtle.ConstantTimeCompare([]byte(req.Fingerprint), []byte(user.KeyFingerprint)) != 1 {
			return nil, errWrongPassphrase
		}
	case "set":
		// The passphrase must not have changed since the page was loaded
		var current int64
		if user.KeyFingerprint != "" {
			current = user.KeysChangedAt
		}
		if current != pending.ReplacesKeys || user.KeysChangedAt >= pending.NewKeysChangedAt {
			return nil, errConflict
		}
		if isNew {
			user = database.User{ID: pending.UserID, CreatedAt: time.Now()}
		}
		user.Email = pending.Email
		user.KeySalt = pending.NewSalt
		user.KeyIterations = keyIterations
		user.KeyFingerprint = req.Fingerprint
		user.KeysChangedAt = pending.NewKeysChangedAt
		if err := tx.Save(&user).Error; err != nil {
			return nil, err
		}
		// Anything signed in before holds a different key
		if err := signOutEverywhere(tx, pending.UserID); err != nil {
			return nil, err
		}
		slog.Info("Sync passphrase set", "userID", pending.UserID)
	}

	if err := tx.Delete(&pending).Error; err != nil {
		return nil, err
	}

	sessionToken := generateHexString(64)
	code := generateHexString(64)
	if err := tx.Create(&database.AuthCode{
		Code:                code,
		ClientID:            pending.ClientID,
		CodeChallenge:       pending.CodeChallenge,
		CodeChallengeMethod: pending.CodeChallengeMethod,
		State:               pending.State,
		KeysJWE:             req.KeysJWE,
		SessionID:           sessionToken,
		UserID:              pending.UserID,
		Email:               pending.Email,
		CreatedAt:           time.Now(),
		ExpiresAt:           time.Now().Add(10 * time.Minute),
	}).Error; err != nil {
		return nil, err
	}

	tokenID, hawkKey, err := DeriveHawkCredentialsFromHex(sessionToken)
	if err != nil {
		return nil, err
	}
	if err := tx.Create(&database.Session{
		ID:           sessionToken,
		TokenID:      tokenID,
		HawkKey:      hawkKey,
		UserID:       pending.UserID,
		CreatedAt:    time.Now(),
		LastAccessAt: time.Now(),
	}).Error; err != nil {
		return nil, err
	}

	return map[string]any{
		"code":         code,
		"state":        pending.State,
		"sessionToken": sessionToken,
		"uid":          pending.UserID,
		"email":        pending.AccountEmail,
		"verified":     pending.Verified,
	}, nil
}

// signOutEverywhere removes every credential and device of a user
func signOutEverywhere(tx *gorm.DB, userID string) error {
	devices := tx.Model(&database.Device{}).Select("id").Where("user_id = ?", userID)
	if err := tx.Where("device_id IN (?)", devices).Delete(&database.DeviceCommand{}).Error; err != nil {
		return err
	}
	for _, model := range []any{&database.Device{}, &database.Session{}, &database.OAuthToken{}, &database.AuthCode{}} {
		if err := tx.Where("user_id = ?", userID).Delete(model).Error; err != nil {
			return err
		}
	}
	return nil
}
