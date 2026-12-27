package database

import (
	"encoding/json"
	"log"
	"log/slog"
	"os"
	"time"

	"gorm.io/driver/postgres"
	"gorm.io/gorm"
	"gorm.io/gorm/clause"
	"gorm.io/gorm/logger"
)

// Device represents a registered Firefox device
type Device struct {
	ID            string `gorm:"primaryKey"`
	UserID        string `gorm:"index;not null"`
	Name          string
	Type          string
	PushCallback  *string
	PushPublicKey *string
	PushAuthKey   *string
	// Commands the device accepts, with the public keys to encrypt them
	AvailableCommands map[string]string `gorm:"serializer:json"`
	CreatedAt         time.Time
	LastAccessAt      time.Time
}

// DeviceCommand is a command queued for a device. The ID is the queue index.
type DeviceCommand struct {
	ID        uint64          `gorm:"primaryKey"`
	DeviceID  string          `gorm:"index;not null"`
	Command   string          `gorm:"not null"`
	Payload   json.RawMessage `gorm:"serializer:json"`
	Sender    string
	ExpiresAt time.Time
}

// AuthCode represents an OAuth authorization code
type AuthCode struct {
	Code                string `gorm:"primaryKey"`
	ClientID            string
	CodeChallenge       string
	CodeChallengeMethod string
	State               string
	KeysJWE             string // Sync key, encrypted by the browser for Firefox
	SessionID           string // Session created by the same sign-in
	UserID              string `gorm:"index"`
	Email               string // User's email address
	CreatedAt           time.Time
	ExpiresAt           time.Time
}

// OAuthToken represents an issued OAuth token
type OAuthToken struct {
	ID           uint   `gorm:"primaryKey"`
	AccessToken  string `gorm:"uniqueIndex"`
	RefreshToken string `gorm:"uniqueIndex"`
	UserID       string `gorm:"index;not null"`
	ClientID     string
	Scope        string
	DeviceID     *string
	CreatedAt    time.Time
	ExpiresAt    time.Time // Of the access token
	// Set only when the client was given the refresh token
	LastUsedAt *time.Time
	SessionID  string // Session created by the same sign-in
}

// Session represents a user session
type Session struct {
	ID           string `gorm:"primaryKey"`  // The raw sessionToken (hex)
	TokenID      string `gorm:"uniqueIndex"` // Derived Hawk tokenId (hex) - used for Hawk auth lookup
	HawkKey      []byte `gorm:"not null"`    // Derived reqHMACkey for Hawk MAC verification
	UserID       string `gorm:"index;not null"`
	DeviceID     *string
	CreatedAt    time.Time
	LastAccessAt time.Time
}

// User represents a Firefox Account user
type User struct {
	ID            string `gorm:"primaryKey"` // MD5 hash of username/email
	Email         string `gorm:"index"`      // User's email address
	KeysChangedAt int64  // Unix timestamp, set once on first login, used in JWT fxa-generation
	CreatedAt     time.Time
	// How the sync passphrase becomes the key. None of these is the key.
	KeySalt        string
	KeyIterations  int
	KeyFingerprint string // Catches a mistyped passphrase
}

// PendingLogin is an authenticated sign-in waiting for the sync passphrase
type PendingLogin struct {
	ID                  string `gorm:"primaryKey"`
	UserID              string `gorm:"not null"`
	Email               string // Stored on the user
	AccountEmail        string // Reported to Firefox
	Verified            bool
	ClientID            string
	State               string
	CodeChallenge       string
	CodeChallengeMethod string
	ReplacesKeys        int64 // KeysChangedAt of the passphrase at page load, or 0
	NewSalt             string
	NewKeysChangedAt    int64
	ExpiresAt           time.Time
}

// LocalUser represents a locally authenticated user with password
type LocalUser struct {
	ID           string `gorm:"primaryKey"` // Same as User.ID
	Email        string `gorm:"uniqueIndex;not null"`
	PasswordHash string `gorm:"not null"` // bcrypt hash
	CreatedAt    time.Time
	UpdatedAt    time.Time
}

// OIDCState stores OIDC state tokens for CSRF protection
type OIDCState struct {
	State     string `gorm:"primaryKey"`
	CreatedAt time.Time
	ExpiresAt time.Time
}

// Connect initializes the database connection and runs migrations
func Connect(databaseURI string) (*gorm.DB, error) {
	db, err := gorm.Open(postgres.Open(databaseURI), &gorm.Config{
		// Query parameters include tokens, so they must never be logged
		Logger: logger.New(log.New(os.Stdout, "\r\n", log.LstdFlags), logger.Config{
			SlowThreshold:             200 * time.Millisecond,
			LogLevel:                  logger.Warn,
			IgnoreRecordNotFoundError: true,
			ParameterizedQueries:      true,
		}),
	})
	if err != nil {
		return nil, err
	}

	slog.Info("Connected to database")

	// Auto-migrate schemas
	err = db.AutoMigrate(&Device{}, &AuthCode{}, &OAuthToken{}, &Session{}, &User{}, &LocalUser{}, &OIDCState{}, &DeviceCommand{}, &PendingLogin{})
	if err != nil {
		return nil, err
	}

	slog.Info("Database migrations completed")

	// Start cleanup routine
	go startCleanupRoutine(db)

	return db, nil
}

// RefreshTokenCutoff is the oldest last use at which a refresh token still works
func RefreshTokenCutoff() time.Time {
	return time.Now().Add(-30 * 24 * time.Hour)
}

// DeleteUnlinkedDevice removes a device once no session or token refers to it
func DeleteUnlinkedDevice(db *gorm.DB, deviceID *string) error {
	if deviceID == nil {
		return nil
	}
	result := db.Where("id = ?", *deviceID).
		Where("NOT EXISTS (SELECT 1 FROM sessions WHERE device_id = ?)", *deviceID).
		Where("NOT EXISTS (SELECT 1 FROM o_auth_tokens WHERE device_id = ?)", *deviceID).
		Delete(&Device{})
	if result.Error != nil || result.RowsAffected == 0 {
		return result.Error
	}
	return db.Where("device_id = ?", *deviceID).Delete(&DeviceCommand{}).Error
}

// startCleanupRoutine periodically removes expired auth codes and tokens
func startCleanupRoutine(db *gorm.DB) {
	ticker := time.NewTicker(15 * time.Minute)
	defer ticker.Stop()

	// Run once at startup
	Cleanup(db)

	for range ticker.C {
		Cleanup(db)
	}
}

// Cleanup removes everything that has expired
func Cleanup(db *gorm.DB) {
	now := time.Now()

	// Delete expired auth codes
	result := db.Where("expires_at < ?", now).Delete(&AuthCode{})
	if result.RowsAffected > 0 {
		slog.Info("Cleaned up expired auth codes", "count", result.RowsAffected)
	}

	// Delete refresh tokens not used in 30 days, and other access token records
	// 7 days after they expire
	var tokens []OAuthToken
	result = db.Clauses(clause.Returning{}).
		Where("last_used_at < ? OR (last_used_at IS NULL AND expires_at < ?)", RefreshTokenCutoff(), now.Add(-7*24*time.Hour)).
		Delete(&tokens)
	if result.RowsAffected > 0 {
		slog.Info("Cleaned up expired OAuth tokens", "count", result.RowsAffected)
	}
	for _, token := range tokens {
		if err := DeleteUnlinkedDevice(db, token.DeviceID); err != nil {
			slog.Error("Failed to delete device of expired token", "error", err)
		}
	}

	// Delete stale sessions (not accessed in 30 days) and their devices
	staleThreshold := now.Add(-30 * 24 * time.Hour)
	var sessions []Session
	result = db.Clauses(clause.Returning{}).Where("last_access_at < ?", staleThreshold).Delete(&sessions)
	if result.RowsAffected > 0 {
		slog.Info("Cleaned up stale sessions", "count", result.RowsAffected)
	}
	for _, session := range sessions {
		if err := DeleteUnlinkedDevice(db, session.DeviceID); err != nil {
			slog.Error("Failed to delete device of stale session", "error", err)
		}
	}

	db.Where("expires_at < ?", now).Delete(&DeviceCommand{})
	db.Where("expires_at < ?", now).Delete(&PendingLogin{})

	// Delete expired OIDC states
	result = db.Where("expires_at < ?", now).Delete(&OIDCState{})
	if result.RowsAffected > 0 {
		slog.Info("Cleaned up expired OIDC states", "count", result.RowsAffected)
	}
}
