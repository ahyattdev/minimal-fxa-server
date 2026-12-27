package oauth

import (
	"crypto/sha256"
	"crypto/subtle"
	"errors"
	"time"

	"github.com/ahyattdev/minimal-fxa-server/database"
	"gorm.io/gorm/clause"
)

var errInvalidGrant = errors.New("invalid grant")

// redeemAuthCode consumes an authorization code and checks that the caller is
// the client that asked for it (PKCE, RFC 7636). The delete is atomic and not
// rolled back on failure, so every code gets exactly one attempt.
func (h *Handler) redeemAuthCode(code, clientID, verifier string) (database.AuthCode, error) {
	var codes []database.AuthCode
	err := h.db.Clauses(clause.Returning{}).
		Where("code = ? AND expires_at > ?", code, time.Now()).
		Delete(&codes).Error
	if err != nil {
		return database.AuthCode{}, err
	}
	if len(codes) != 1 {
		return database.AuthCode{}, errInvalidGrant
	}

	authCode := codes[0]
	sum := sha256.Sum256([]byte(verifier))
	if authCode.ClientID != clientID ||
		authCode.CodeChallengeMethod != "S256" ||
		subtle.ConstantTimeCompare([]byte(base64URLEncode(sum[:])), []byte(authCode.CodeChallenge)) != 1 {
		return database.AuthCode{}, errInvalidGrant
	}
	return authCode, nil
}
