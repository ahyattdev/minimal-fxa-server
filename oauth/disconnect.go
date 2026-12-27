package oauth

import (
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"

	"github.com/ahyattdev/minimal-fxa-server/database"
	"gorm.io/gorm"
)

const deviceDisconnected = "fxaccounts:device_disconnected"

// handleDeviceDestroy signs a device out: every credential it holds is revoked
func (h *Handler) handleDeviceDestroy(w http.ResponseWriter, r *http.Request) {
	userID, _, err := h.getUserFromRequest(r)
	if err != nil {
		slog.Warn("Device destroy: failed to get user from request", "error", err)
		http.Error(w, "Unauthorized", http.StatusUnauthorized)
		return
	}

	var req struct {
		ID string `json:"id"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil || req.ID == "" {
		http.Error(w, `{"error":"invalid_request"}`, http.StatusBadRequest)
		return
	}
	current := h.currentDeviceID(r)

	var device database.Device
	err = h.db.Transaction(func(tx *gorm.DB) error {
		if err := tx.Where("id = ? AND user_id = ?", req.ID, userID).Take(&device).Error; err != nil {
			return err
		}
		// A phone also has the session it signed in with, linked through its token
		signedInWith := tx.Model(&database.OAuthToken{}).Select("session_id").
			Where("device_id = ? AND session_id <> ''", device.ID)
		if err := tx.Where("device_id = ? OR id IN (?)", device.ID, signedInWith).Delete(&database.Session{}).Error; err != nil {
			return err
		}
		if err := tx.Where("device_id = ?", device.ID).Delete(&database.OAuthToken{}).Error; err != nil {
			return err
		}
		if err := tx.Where("device_id = ?", device.ID).Delete(&database.DeviceCommand{}).Error; err != nil {
			return err
		}
		return tx.Delete(&device).Error
	})
	if errors.Is(err, gorm.ErrRecordNotFound) {
		writeUnknownDevice(w)
		return
	}
	if err != nil {
		slog.Error("Failed to destroy device", "error", err)
		http.Error(w, "Internal server error", http.StatusInternalServerError)
		return
	}
	slog.Info("Device signed out", "deviceID", device.ID)

	// Tell the device so it signs out right away. It is already revoked, so a
	// failed push only delays when it notices.
	if device.ID != current && device.PushCallback != nil && h.vapid.PrivateKey != "" && h.vapid.PublicKey != "" {
		message, _ := json.Marshal(map[string]any{
			"version": 1,
			"command": deviceDisconnected,
			"data":    map[string]string{"id": device.ID},
		})
		if err := h.sendPushNotification(device, message, 24*60*60); err != nil {
			slog.Warn("Failed to send push notification", "deviceID", device.ID, "error", err)
		}
	}

	w.Header().Set("Content-Type", "application/json")
	w.Write([]byte("{}"))
}
