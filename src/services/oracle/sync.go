package main

import (
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"strings"

	apierr "eth-adam/services/pkg/errors"
	"eth-adam/services/pkg/schema"
	"eth-adam/services/pkg/validate"
)

const (
	maxSyncBodyBytes     = 64 << 10
	maxMarkReadBodyBytes = 8 << 10
	maxEngineVersionLen  = 128
)

var validSyncAnalyzerKinds = map[schema.AnalyzerKind]bool{
	schema.AnalyzerSBOM: true,
	schema.AnalyzerSAST: true,
	schema.AnalyzerDAST: true,
	schema.AnalyzerLLM:  true,
}

type syncAnalyzersRequest struct {
	Analyzers []schema.AnalyzerVersionInfo `json:"analyzers"`
}

type notificationListResponse struct {
	Items []schema.DeveloperNotification `json:"items"`
}

type markNotificationReadRequest struct {
	UserID string `json:"userId"`
}

func validateSyncAnalyzers(req syncAnalyzersRequest) error {
	if len(req.Analyzers) == 0 || len(req.Analyzers) > len(validSyncAnalyzerKinds) {
		return errors.New("analyzers must contain between 1 and 4 entries")
	}
	seen := make(map[schema.AnalyzerKind]bool, len(req.Analyzers))
	for _, item := range req.Analyzers {
		if !validSyncAnalyzerKinds[item.Kind] {
			return fmt.Errorf("unknown analyzer kind: %s", item.Kind)
		}
		if seen[item.Kind] {
			return fmt.Errorf("duplicate analyzer kind: %s", item.Kind)
		}
		if len(item.EngineVersion) == 0 || len(item.EngineVersion) > maxEngineVersionLen {
			return fmt.Errorf("invalid engineVersion length for %s", item.Kind)
		}
		if err := validate.SafeString(item.EngineVersion); err != nil {
			return err
		}
		if err := validate.SHA256Hex(item.RulesetHash); err != nil {
			return fmt.Errorf("invalid rulesetHash for %s: %w", item.Kind, err)
		}
		seen[item.Kind] = true
	}
	return nil
}

func (s *oracleServer) handleSyncAnalyzers(w http.ResponseWriter, r *http.Request) {
	var req syncAnalyzersRequest
	if err := decodeStrictJSON(w, r, maxSyncBodyBytes, &req); err != nil {
		apierr.WritePublic(w, http.StatusBadRequest, "BAD_REQUEST", "Payload sync analizzatori non valido.", err)
		return
	}
	if err := validateSyncAnalyzers(req); err != nil {
		apierr.WritePublic(w, http.StatusBadRequest, "BAD_REQUEST", "Dati versioni analizzatori non validi.", err)
		return
	}

	updated, created, err := s.store.SyncAnalyzerVersions(r.Context(), req.Analyzers, s.now())
	if err != nil {
		writeStoreError(w, err, "Impossibile sincronizzare le versioni degli analizzatori.")
		return
	}
	writeJSON(w, http.StatusOK, map[string]int{
		"updated":              updated,
		"notificationsCreated": created,
	})
}

func (s *oracleServer) handleListNotifications(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	uid, err := normalizeUUID(q.Get("userId"))
	if err != nil {
		apierr.WritePublic(w, http.StatusBadRequest, "BAD_REQUEST", "userId non valido.", err)
		return
	}
	onlyUnread := false
	if rawUnread := strings.TrimSpace(q.Get("onlyUnread")); rawUnread != "" {
		parsed, err := strconv.ParseBool(rawUnread)
		if err != nil {
			apierr.WritePublic(w, http.StatusBadRequest, "BAD_REQUEST", "onlyUnread non valido.", err)
			return
		}
		onlyUnread = parsed
	}
	limit := defaultListLimit
	if rawLimit := strings.TrimSpace(q.Get("limit")); rawLimit != "" {
		parsed, err := strconv.Atoi(rawLimit)
		if err != nil || parsed < 1 || parsed > maxListLimit {
			apierr.WritePublic(w, http.StatusBadRequest, "BAD_REQUEST", "limit deve essere compreso tra 1 e 100.", err)
			return
		}
		limit = parsed
	}

	items, err := s.store.ListNotifications(r.Context(), uid, onlyUnread, limit)
	if err != nil {
		writeStoreError(w, err, "Impossibile leggere le notifiche.")
		return
	}
	if items == nil {
		items = []schema.DeveloperNotification{}
	}
	writeJSON(w, http.StatusOK, notificationListResponse{Items: items})
}

func (s *oracleServer) handleMarkNotificationRead(w http.ResponseWriter, r *http.Request) {
	notifID, err := normalizeUUID(r.PathValue("notificationId"))
	if err != nil {
		apierr.WritePublic(w, http.StatusBadRequest, "BAD_REQUEST", "notificationId non valido.", err)
		return
	}
	var req markNotificationReadRequest
	if err := decodeStrictJSON(w, r, maxMarkReadBodyBytes, &req); err != nil {
		apierr.WritePublic(w, http.StatusBadRequest, "BAD_REQUEST", "Payload lettura notifica non valido.", err)
		return
	}
	uid, err := normalizeUUID(req.UserID)
	if err != nil {
		apierr.WritePublic(w, http.StatusBadRequest, "BAD_REQUEST", "userId non valido.", err)
		return
	}

	updated, err := s.store.MarkNotificationRead(r.Context(), notifID, uid, s.now())
	if err != nil {
		writeStoreError(w, err, "Impossibile aggiornare la notifica.")
		return
	}
	writeJSON(w, http.StatusOK, updated)
}
