package server

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"

	"github.com/plat5dev/auth/keys"
	"github.com/plat5dev/auth/store"
)

func (s *Server) handleDevToken(w http.ResponseWriter, r *http.Request, reqID string) {
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", "POST")
		s.writeAPIError(w, http.StatusMethodNotAllowed, "invalid_request_error", "METHOD_NOT_ALLOWED", "POST only", reqID, nil)
		return
	}
	var body struct {
		Email    string `json:"email"`
		ClientID string `json:"client_id"`
		Audience string `json:"audience"`
	}
	dec := json.NewDecoder(r.Body)
	dec.DisallowUnknownFields()
	if err := dec.Decode(&body); err != nil {
		s.writeAPIError(w, http.StatusBadRequest, "invalid_request_error", "INVALID_REQUEST", "Invalid JSON body", reqID, nil)
		return
	}
	var trailing any
	if err := dec.Decode(&trailing); !errors.Is(err, io.EOF) {
		s.writeAPIError(w, http.StatusBadRequest, "invalid_request_error", "INVALID_REQUEST", "Invalid JSON body", reqID, nil)
		return
	}

	fields := make(map[string]string)
	email := store.NormalizeEmail(body.Email)
	if !store.IsValidEmail(email) {
		fields["email"] = "must be a valid email address"
	}
	clientID := strings.TrimSpace(body.ClientID)
	if clientID == "" {
		clientID = s.cfg.Clients.FirstID()
		if clientID == "" {
			clientID = "plat5"
		}
	}
	audience := strings.TrimSpace(body.Audience)
	if audience == "" {
		audience = clientID
	}
	client, ok := s.cfg.Clients.Get(clientID)
	if !ok {
		fields["client_id"] = fmt.Sprintf("client_id %q is not allowed", clientID)
	} else if len(client.Audiences) == 0 {
		if audience != client.ID {
			fields["audience"] = fmt.Sprintf("audience %q must match client_id %q when client audiences is empty", audience, client.ID)
		}
	} else if !s.cfg.Clients.IsAudienceAllowed(client.ID, audience) {
		fields["audience"] = fmt.Sprintf("audience %q is not allowed (allowed: %s)", audience, strings.Join(client.Audiences, ", "))
	}

	if len(fields) > 0 {
		s.metrics.RecordDecision("deny")
		s.metrics.RecordFailure("dev", "validation_error")
		s.writeAPIError(w, http.StatusUnprocessableEntity, "invalid_request_error", "VALIDATION_ERROR", "Validation failed.", reqID, map[string]any{"fields": fields})
		return
	}

	user, err := s.store.GetOrCreateUser(r.Context(), "password", email)
	if err != nil {
		s.logger.ErrorContext(r.Context(), "dev token get or create user failed", "request_id", reqID, "err", err)
		s.writeAPIError(w, http.StatusServiceUnavailable, "api_error", "SERVICE_UNAVAILABLE", "Service temporarily unavailable", reqID, nil)
		return
	}
	activeKey, err := s.keys.ActiveKey(r.Context())
	if err != nil {
		s.logger.ErrorContext(r.Context(), "dev token load active key failed", "request_id", reqID, "err", err)
		s.writeAPIError(w, http.StatusServiceUnavailable, "api_error", "SERVICE_UNAVAILABLE", "Service temporarily unavailable", reqID, nil)
		return
	}
	emailClaim := ""
	if s.cfg.TokenEmail {
		emailClaim = email
	}
	accessToken, err := keys.SignAccessToken(keys.AccessTokenInput{
		Key:           activeKey,
		Issuer:        s.resolveIssuerURL(r),
		Subject:       user.ID,
		Audience:      audience,
		ClientID:      clientID,
		Email:         emailClaim,
		EmailVerified: user.EmailVerified,
		TTLSeconds:    keys.AccessTokenTTLSecs,
	})
	if err != nil {
		s.writeAPIError(w, http.StatusInternalServerError, "api_error", "INTERNAL_ERROR", "An unexpected error occurred", reqID, nil)
		return
	}
	s.metrics.RecordDecision("allow")
	s.metrics.RecordSuccess("dev")
	writeJSONNoStore(w, http.StatusOK, map[string]any{
		"access_token": accessToken,
		"token_type":   "Bearer",
		"expires_in":   keys.AccessTokenTTLSecs,
		"user_id":      user.ID,
	})
}
