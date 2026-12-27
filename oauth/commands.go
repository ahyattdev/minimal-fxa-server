package oauth

import (
	"encoding/json"
	"log/slog"
	"net/http"
	"strconv"
	"time"

	"github.com/ahyattdev/minimal-fxa-server/database"
)

// Device commands (send tab, close tab). Payloads are encrypted end to end by
// the browsers, so the server only queues them and tells the target to fetch.

const (
	commandReceived    = "fxaccounts:command_received"
	defaultCommandTTL  = 30 * 24 * time.Hour
	maxCommandsPerPage = 100
	maxInvokeBytes     = 64 * 1024
)

func (h *Handler) handleInvokeCommand(w http.ResponseWriter, r *http.Request) {
	userID, _, err := h.getUserFromRequest(r)
	if err != nil {
		slog.Warn("Invoke command: failed to get user from request", "error", err)
		http.Error(w, "Unauthorized", http.StatusUnauthorized)
		return
	}

	var req struct {
		Target  string          `json:"target"`
		Command string          `json:"command"`
		Payload json.RawMessage `json:"payload"`
		TTL     int             `json:"ttl"` // seconds
	}
	r.Body = http.MaxBytesReader(w, r.Body, maxInvokeBytes)
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil || req.Target == "" || req.Command == "" || len(req.Payload) == 0 {
		http.Error(w, `{"error":"invalid_request"}`, http.StatusBadRequest)
		return
	}

	// Only devices of the same user can be targeted
	var target database.Device
	if err := h.db.Where("id = ? AND user_id = ?", req.Target, userID).Take(&target).Error; err != nil {
		writeUnknownDevice(w)
		return
	}

	ttl := defaultCommandTTL
	if req.TTL > 0 && req.TTL < int(defaultCommandTTL/time.Second) {
		ttl = time.Duration(req.TTL) * time.Second
	}
	command := &database.DeviceCommand{
		DeviceID:  target.ID,
		Command:   req.Command,
		Payload:   req.Payload,
		Sender:    h.currentDeviceID(r),
		ExpiresAt: time.Now().Add(ttl),
	}
	if err := h.db.Create(command).Error; err != nil {
		slog.Error("Failed to queue command", "error", err)
		http.Error(w, "Internal server error", http.StatusInternalServerError)
		return
	}

	// A failed push is not fatal: the target also polls when it syncs
	notified := false
	if h.vapid.PrivateKey != "" && h.vapid.PublicKey != "" {
		message, _ := json.Marshal(map[string]any{
			"version": 1,
			"command": commandReceived,
			"data": map[string]any{
				"command": command.Command,
				"index":   command.ID,
				"sender":  command.Sender,
				"url":     h.baseURL + "/auth/v1/account/device/commands?limit=1&index=" + strconv.FormatUint(command.ID, 10),
			},
		})
		if err := h.sendPushNotification(target, message, int(ttl/time.Second)); err != nil {
			slog.Warn("Failed to send push notification", "deviceID", target.ID, "error", err)
		} else {
			notified = true
		}
	}

	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(map[string]any{"enqueued": true, "notified": notified, "index": command.ID})
}

func (h *Handler) handleDeviceCommands(w http.ResponseWriter, r *http.Request) {
	if _, _, err := h.getUserFromRequest(r); err != nil {
		slog.Warn("Device commands: failed to get user from request", "error", err)
		http.Error(w, "Unauthorized", http.StatusUnauthorized)
		return
	}

	// index is the first command wanted
	index, _ := strconv.ParseUint(r.URL.Query().Get("index"), 10, 63)
	limit, _ := strconv.Atoi(r.URL.Query().Get("limit"))
	if limit <= 0 || limit > maxCommandsPerPage {
		limit = maxCommandsPerPage
	}

	// A device can only read its own queue
	var commands []database.DeviceCommand
	if deviceID := h.currentDeviceID(r); deviceID != "" {
		err := h.db.Where("device_id = ? AND id >= ? AND expires_at > ?", deviceID, index, time.Now()).
			Order("id").Limit(limit + 1).Find(&commands).Error
		if err != nil {
			slog.Error("Failed to fetch commands", "error", err)
			http.Error(w, "Internal server error", http.StatusInternalServerError)
			return
		}
	}

	last := len(commands) <= limit
	commands = commands[:min(len(commands), limit)]

	messages := make([]map[string]any, len(commands))
	for i, c := range commands {
		data := map[string]any{"command": c.Command, "payload": c.Payload}
		if c.Sender != "" {
			data["sender"] = c.Sender
		}
		messages[i] = map[string]any{"index": c.ID, "data": data}
		index = c.ID
	}

	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(map[string]any{"index": index, "last": last, "messages": messages})
}
