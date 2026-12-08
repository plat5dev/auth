package server

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/plat5dev/auth/crypto"
	"github.com/plat5dev/auth/store"
	"github.com/plat5dev/auth/ui"
)

func (s *Server) consumeCodeBestEffort(ctx context.Context, codeID string) {
	cleanupCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 2*time.Second)
	defer cancel()
	_, _ = s.store.ConsumeVerificationCode(cleanupCtx, codeID)
}

func (s *Server) renderBrowserError(w http.ResponseWriter, status int, title, heading, msg, backHref, backLabel string) {
	writeHTML(w, status, ui.RenderErrorPage(s.renderCtx(), title, heading, msg, backHref, backLabel), ui.BuildHTMLSecurityHeaders(), nil)
}

func (s *Server) renderBrowserUnavailable(w http.ResponseWriter, backHref, backLabel string) {
	s.renderBrowserError(w, http.StatusServiceUnavailable,
		"Service Unavailable",
		"Service temporarily unavailable",
		"We couldn't complete your request right now. Please try again in a moment.",
		backHref, backLabel,
	)
}

func (s *Server) renderBrowserInternalError(w http.ResponseWriter, backHref, backLabel string) {
	s.renderBrowserError(w, http.StatusInternalServerError,
		"Unexpected Error",
		"Something went wrong",
		"An unexpected error occurred while processing your request. Please try again.",
		backHref, backLabel,
	)
}

func (s *Server) renderBrowserMethodNotAllowed(w http.ResponseWriter, allow string) {
	writeHTML(w, http.StatusMethodNotAllowed,
		ui.RenderErrorPage(s.renderCtx(), "Method Not Allowed", "Method not allowed", "This page does not accept that request method.", "", ""),
		ui.BuildHTMLSecurityHeaders(),
		map[string]string{"Allow": allow},
	)
}

func (s *Server) handleLogin(w http.ResponseWriter, r *http.Request, reqID string) {
	sess, err := s.requireSession(r)
	if err != nil {
		s.logger.ErrorContext(r.Context(), "load auth session failed", "request_id", reqID, "err", err)
		s.renderBrowserUnavailable(w, "/login", "Try again")
		return
	}
	if sess == nil {
		writeHTML(w, http.StatusBadRequest, ui.RenderSessionExpiredPage(s.renderCtx()), ui.BuildHTMLSecurityHeaders(), nil)
		return
	}
	secHeaders := sessionFormActionHeaders(sess)

	switch r.Method {
	case http.MethodGet:
		notice := ""
		if r.URL.Query().Get("reset") == "1" {
			notice = "Your password has been updated. Sign in with your new password."
		}
		writeHTML(w, http.StatusOK, ui.RenderLoginPage(s.renderCtx(), "", "", notice), secHeaders, nil)

	case http.MethodPost:
		if ui.IsCrossOriginPost(r, s.cfg.PublicIssuerURL) {
			writeHTML(w, http.StatusForbidden, ui.RenderCrossOriginForbiddenPage(s.renderCtx()), ui.BuildHTMLSecurityHeaders(), nil)
			return
		}
		ip := s.resolveClientIP(r)
		if retry := s.checkRateLimit("login", "ip", ip); retry > 0 {
			s.metrics.RecordDecision("deny")
			s.metrics.RecordFailure("password", "rate_limited")
			writeHTML(w, http.StatusTooManyRequests, ui.RenderLoginPage(s.renderCtx(), "", "Too many sign-in attempts. Please try again shortly.", ""), secHeaders, map[string]string{"Retry-After": strconv.Itoa(retry)})
			return
		}
		form, ok := parseFormBody(r)
		if !ok {
			writeHTML(w, http.StatusBadRequest, ui.RenderLoginPage(s.renderCtx(), "", "Invalid form submission.", ""), secHeaders, nil)
			return
		}
		email := store.NormalizeEmail(form.Get("email"))
		password := form.Get("password")

		if retry := s.checkRateLimit("login", "email", email); retry > 0 {
			s.metrics.RecordDecision("deny")
			s.metrics.RecordFailure("password", "rate_limited")
			writeHTML(w, http.StatusTooManyRequests, ui.RenderLoginPage(s.renderCtx(), email, "Too many sign-in attempts. Please try again shortly.", ""), secHeaders, map[string]string{"Retry-After": strconv.Itoa(retry)})
			return
		}

		verified := false
		if len(password) <= crypto.MaxPasswordLength && len(email) <= store.MaxEmailLength {
			var storedHash string
			var found bool
			if email != "" {
				storedHash, found, err = s.store.GetPasswordHash(r.Context(), email)
				if err != nil {
					s.logger.ErrorContext(r.Context(), "load password hash failed", "request_id", reqID, "err", err)
					s.renderBrowserUnavailable(w, "/login", "Back to sign in")
					return
				}
			}
			var verifyErr error
			if found {
				verified, verifyErr = crypto.VerifyPasswordContext(r.Context(), password, storedHash)
			} else {
				_, verifyErr = crypto.VerifyPasswordContext(r.Context(), password, s.getDummyPasswordHash())
			}
			if verifyErr != nil {
				s.renderBrowserUnavailable(w, "/login", "Back to sign in")
				return
			}
		}

		if !verified {
			s.metrics.RecordDecision("deny")
			s.metrics.RecordFailure("password", "invalid_credentials")
			writeHTML(w, http.StatusUnauthorized, ui.RenderLoginPage(s.renderCtx(), email, "Invalid email or password.", ""), secHeaders, nil)
			return
		}
		s.completeAuthorization(w, r, sess, email, reqID)

	default:
		s.renderBrowserMethodNotAllowed(w, "GET, POST")
	}
}

func (s *Server) handleRegister(w http.ResponseWriter, r *http.Request, reqID string) {
	if s.cfg.DisableSignup {
		writeHTML(w, http.StatusForbidden, ui.RenderSignupDisabledPage(s.renderCtx()), ui.BuildHTMLSecurityHeaders(), nil)
		return
	}
	sess, err := s.requireSession(r)
	if err != nil {
		s.logger.ErrorContext(r.Context(), "load auth session failed", "request_id", reqID, "err", err)
		s.renderBrowserUnavailable(w, "/register", "Try again")
		return
	}
	if sess == nil {
		writeHTML(w, http.StatusBadRequest, ui.RenderSessionExpiredPage(s.renderCtx()), ui.BuildHTMLSecurityHeaders(), nil)
		return
	}
	secHeaders := sessionFormActionHeaders(sess)

	switch r.Method {
	case http.MethodGet:
		writeHTML(w, http.StatusOK, ui.RenderRegisterPage(s.renderCtx(), "", ""), secHeaders, nil)

	case http.MethodPost:
		if ui.IsCrossOriginPost(r, s.cfg.PublicIssuerURL) {
			writeHTML(w, http.StatusForbidden, ui.RenderCrossOriginForbiddenPage(s.renderCtx()), ui.BuildHTMLSecurityHeaders(), nil)
			return
		}
		ip := s.resolveClientIP(r)
		if retry := s.checkRateLimit("register", "ip", ip); retry > 0 {
			s.metrics.RecordDecision("deny")
			s.metrics.RecordFailure("password", "rate_limited")
			writeHTML(w, http.StatusTooManyRequests, ui.RenderRegisterPage(s.renderCtx(), "", "Too many registration attempts. Please try again shortly."), secHeaders, map[string]string{"Retry-After": strconv.Itoa(retry)})
			return
		}
		form, ok := parseFormBody(r)
		if !ok {
			writeHTML(w, http.StatusBadRequest, ui.RenderRegisterPage(s.renderCtx(), "", "Invalid form submission."), secHeaders, nil)
			return
		}
		email := store.NormalizeEmail(form.Get("email"))
		password := form.Get("password")
		confirm := form.Get("confirm")

		if !store.IsValidEmail(email) {
			writeHTML(w, http.StatusBadRequest, ui.RenderRegisterPage(s.renderCtx(), email, "Please enter a valid email address."), secHeaders, nil)
			return
		}
		if retry := s.checkRateLimit("register", "email", email); retry > 0 {
			s.metrics.RecordDecision("deny")
			s.metrics.RecordFailure("password", "rate_limited")
			writeHTML(w, http.StatusTooManyRequests, ui.RenderRegisterPage(s.renderCtx(), email, "Too many verification codes requested. Please try again shortly."), secHeaders, map[string]string{"Retry-After": strconv.Itoa(retry)})
			return
		}
		if len(password) < crypto.MinPasswordLength {
			writeHTML(w, http.StatusBadRequest, ui.RenderRegisterPage(s.renderCtx(), email, "Password must be at least 8 characters."), secHeaders, nil)
			return
		}
		if len(password) > crypto.MaxPasswordLength {
			writeHTML(w, http.StatusBadRequest, ui.RenderRegisterPage(s.renderCtx(), email, fmt.Sprintf("Password must be at most %d characters.", crypto.MaxPasswordLength)), secHeaders, nil)
			return
		}
		if password != confirm {
			writeHTML(w, http.StatusBadRequest, ui.RenderRegisterPage(s.renderCtx(), email, "Passwords do not match."), secHeaders, nil)
			return
		}
		if _, exists, err := s.store.GetPasswordHash(r.Context(), email); err != nil {
			s.logger.ErrorContext(r.Context(), "check existing email failed", "request_id", reqID, "err", err)
			s.renderBrowserUnavailable(w, "/register", "Back to registration")
			return
		} else if exists {
			writeHTML(w, http.StatusConflict, ui.RenderRegisterPage(s.renderCtx(), email, "An account with this email already exists. Try signing in."), secHeaders, nil)
			return
		}

		code, err := crypto.GenerateSixDigitCode()
		if err != nil {
			s.renderBrowserInternalError(w, "/register", "Back to registration")
			return
		}
		pwHash, err := crypto.HashPasswordContext(r.Context(), password)
		if err != nil {
			s.renderBrowserUnavailable(w, "/register", "Back to registration")
			return
		}
		codeID, err := s.store.CreateVerificationCode(r.Context(), store.VerificationCode{
			Purpose:      store.PurposeRegister,
			Email:        email,
			SessionID:    sess.ID,
			CodeHash:     crypto.SHA256Hex(code),
			PasswordHash: pwHash,
			ExpiresAt:    time.Now().Add(verificationCodeTTL),
		})
		if err != nil {
			s.logger.ErrorContext(r.Context(), "create registration code failed", "request_id", reqID, "err", err)
			s.renderBrowserUnavailable(w, "/register", "Back to registration")
			return
		}
		if err := s.sendCode(r.Context(), email, code); err != nil {
			s.consumeCodeBestEffort(r.Context(), codeID)
			var deliveryErr *ui.ErrEmailDelivery
			if errors.As(err, &deliveryErr) {
				writeHTML(w, http.StatusServiceUnavailable, ui.RenderRegisterPage(s.renderCtx(), email, deliveryErr.ClientMessage), secHeaders, nil)
				return
			}
			s.renderBrowserInternalError(w, "/register", "Back to registration")
			return
		}
		writeHTML(w, http.StatusOK, ui.RenderRegisterVerifyPage(s.renderCtx(), email, ""), secHeaders, nil)

	default:
		s.renderBrowserMethodNotAllowed(w, "GET, POST")
	}
}

func (s *Server) handleRegisterVerify(w http.ResponseWriter, r *http.Request, reqID string) {
	if s.cfg.DisableSignup {
		writeHTML(w, http.StatusForbidden, ui.RenderSignupDisabledPage(s.renderCtx()), ui.BuildHTMLSecurityHeaders(), nil)
		return
	}
	sess, err := s.requireSession(r)
	if err != nil {
		s.logger.ErrorContext(r.Context(), "load auth session failed", "request_id", reqID, "err", err)
		s.renderBrowserUnavailable(w, "/register", "Back to registration")
		return
	}
	if sess == nil {
		writeHTML(w, http.StatusBadRequest, ui.RenderSessionExpiredPage(s.renderCtx()), ui.BuildHTMLSecurityHeaders(), nil)
		return
	}
	secHeaders := sessionFormActionHeaders(sess)

	if r.Method != http.MethodPost {
		s.renderBrowserMethodNotAllowed(w, "POST")
		return
	}
	if ui.IsCrossOriginPost(r, s.cfg.PublicIssuerURL) {
		writeHTML(w, http.StatusForbidden, ui.RenderCrossOriginForbiddenPage(s.renderCtx()), ui.BuildHTMLSecurityHeaders(), nil)
		return
	}
	ip := s.resolveClientIP(r)
	if retry := s.checkRateLimit("registerVerify", "ip", ip); retry > 0 {
		s.metrics.RecordDecision("deny")
		s.metrics.RecordFailure("password", "rate_limited")
		writeHTML(w, http.StatusTooManyRequests, ui.RenderRegisterPage(s.renderCtx(), "", "Too many verification attempts. Please try again shortly."), secHeaders, map[string]string{"Retry-After": strconv.Itoa(retry)})
		return
	}
	form, ok := parseFormBody(r)
	if !ok {
		writeHTML(w, http.StatusBadRequest, ui.RenderRegisterPage(s.renderCtx(), "", "Invalid form submission."), secHeaders, nil)
		return
	}
	email := store.NormalizeEmail(form.Get("email"))
	code := strings.TrimSpace(form.Get("code"))
	if retry := s.checkRateLimit("registerVerify", "email", email); retry > 0 {
		s.metrics.RecordDecision("deny")
		s.metrics.RecordFailure("password", "rate_limited")
		writeHTML(w, http.StatusTooManyRequests, ui.RenderRegisterVerifyPage(s.renderCtx(), email, "Too many verification attempts. Please try again shortly."), secHeaders, map[string]string{"Retry-After": strconv.Itoa(retry)})
		return
	}

	claimed, err := s.store.ClaimVerificationAttempt(r.Context(), store.PurposeRegister, email, sess.ID, maxVerificationAttempts)
	if err != nil {
		s.logger.ErrorContext(r.Context(), "claim registration code failed", "request_id", reqID, "err", err)
		s.renderBrowserUnavailable(w, "/register", "Back to registration")
		return
	}
	if claimed == nil {
		s.metrics.RecordDecision("deny")
		s.metrics.RecordFailure("password", "invalid_code")
		writeHTML(w, http.StatusBadRequest, ui.RenderRegisterVerifyPage(s.renderCtx(), email, "Verification code expired or too many attempts. Request a new code below."), secHeaders, nil)
		return
	}
	if !crypto.ConstantTimeEqual(crypto.SHA256Hex(code), claimed.CodeHash) {
		s.metrics.RecordDecision("deny")
		s.metrics.RecordFailure("password", "invalid_code")
		writeHTML(w, http.StatusBadRequest, ui.RenderRegisterVerifyPage(s.renderCtx(), email, "Invalid verification code."), secHeaders, nil)
		return
	}
	if claimed.PasswordHash == "" {
		writeHTML(w, http.StatusBadRequest, ui.RenderRegisterVerifyPage(s.renderCtx(), email, "Verification code is no longer valid. Request a new code below."), secHeaders, nil)
		return
	}
	regStatus, _, err := s.store.CompleteRegistrationAtomic(r.Context(), claimed.ID, email, claimed.PasswordHash)
	if err != nil {
		s.logger.ErrorContext(r.Context(), "complete registration failed", "request_id", reqID, "err", err)
		s.renderBrowserUnavailable(w, "/register", "Back to registration")
		return
	}
	switch regStatus {
	case store.RegisterCodeInvalid:
		s.metrics.RecordDecision("deny")
		s.metrics.RecordFailure("password", "invalid_code")
		writeHTML(w, http.StatusBadRequest, ui.RenderRegisterVerifyPage(s.renderCtx(), email, "Verification code is no longer valid. Request a new code below."), secHeaders, nil)
		return
	case store.RegisterConflict:
		writeHTML(w, http.StatusConflict, ui.RenderRegisterPage(s.renderCtx(), email, "An account with this email already exists. Try signing in."), secHeaders, nil)
		return
	}
	s.completeAuthorization(w, r, sess, email, reqID)
}

func (s *Server) handleReset(w http.ResponseWriter, r *http.Request, reqID string) {
	if s.cfg.HidePasswordReset {
		writeHTML(w, http.StatusForbidden, ui.RenderResetUnavailablePage(s.renderCtx()), ui.BuildHTMLSecurityHeaders(), nil)
		return
	}
	sess, err := s.requireSession(r)
	if err != nil {
		s.logger.ErrorContext(r.Context(), "load auth session failed", "request_id", reqID, "err", err)
		s.renderBrowserUnavailable(w, "/reset", "Try again")
		return
	}
	if sess == nil {
		writeHTML(w, http.StatusBadRequest, ui.RenderSessionExpiredPage(s.renderCtx()), ui.BuildHTMLSecurityHeaders(), nil)
		return
	}

	switch r.Method {
	case http.MethodGet:
		writeHTML(w, http.StatusOK, ui.RenderResetPage(s.renderCtx(), "", ""), ui.BuildHTMLSecurityHeaders(), nil)

	case http.MethodPost:
		if ui.IsCrossOriginPost(r, s.cfg.PublicIssuerURL) {
			writeHTML(w, http.StatusForbidden, ui.RenderCrossOriginForbiddenPage(s.renderCtx()), ui.BuildHTMLSecurityHeaders(), nil)
			return
		}
		ip := s.resolveClientIP(r)
		if retry := s.checkRateLimit("reset", "ip", ip); retry > 0 {
			s.metrics.RecordDecision("deny")
			s.metrics.RecordFailure("password", "rate_limited")
			writeHTML(w, http.StatusTooManyRequests, ui.RenderResetPage(s.renderCtx(), "", "Too many reset requests. Please try again shortly."), ui.BuildHTMLSecurityHeaders(), map[string]string{"Retry-After": strconv.Itoa(retry)})
			return
		}
		form, ok := parseFormBody(r)
		if !ok {
			writeHTML(w, http.StatusBadRequest, ui.RenderResetPage(s.renderCtx(), "", "Invalid form submission."), ui.BuildHTMLSecurityHeaders(), nil)
			return
		}
		email := store.NormalizeEmail(form.Get("email"))
		if !store.IsValidEmail(email) {
			writeHTML(w, http.StatusBadRequest, ui.RenderResetPage(s.renderCtx(), email, "Please enter a valid email address."), ui.BuildHTMLSecurityHeaders(), nil)
			return
		}
		if retry := s.checkRateLimit("reset", "email", email); retry > 0 {
			s.metrics.RecordDecision("deny")
			s.metrics.RecordFailure("password", "rate_limited")
			writeHTML(w, http.StatusTooManyRequests, ui.RenderResetPage(s.renderCtx(), email, "Too many reset requests. Please try again shortly."), ui.BuildHTMLSecurityHeaders(), map[string]string{"Retry-After": strconv.Itoa(retry)})
			return
		}
		_, exists, err := s.store.GetPasswordHash(r.Context(), email)
		if err != nil {
			s.logger.ErrorContext(r.Context(), "lookup reset email failed", "request_id", reqID, "err", err)
			s.renderBrowserUnavailable(w, "/reset", "Back to password reset")
			return
		}
		if exists {
			code, err := crypto.GenerateSixDigitCode()
			if err != nil {
				s.renderBrowserInternalError(w, "/reset", "Back to password reset")
				return
			}
			codeID, err := s.store.CreateVerificationCode(r.Context(), store.VerificationCode{
				Purpose:   store.PurposeReset,
				Email:     email,
				SessionID: sess.ID,
				CodeHash:  crypto.SHA256Hex(code),
				ExpiresAt: time.Now().Add(verificationCodeTTL),
			})
			if err != nil {
				s.logger.ErrorContext(r.Context(), "create reset code failed", "request_id", reqID, "err", err)
				s.renderBrowserUnavailable(w, "/reset", "Back to password reset")
				return
			}
			if err := s.sendCode(r.Context(), email, code); err != nil {
				s.consumeCodeBestEffort(r.Context(), codeID)
				var deliveryErr *ui.ErrEmailDelivery
				if errors.As(err, &deliveryErr) {
					writeHTML(w, http.StatusServiceUnavailable, ui.RenderResetPage(s.renderCtx(), email, deliveryErr.ClientMessage), ui.BuildHTMLSecurityHeaders(), nil)
					return
				}
				s.renderBrowserInternalError(w, "/reset", "Back to password reset")
				return
			}
		}
		writeHTML(w, http.StatusOK, ui.RenderResetVerifyPage(s.renderCtx(), email, ""), ui.BuildHTMLSecurityHeaders(), nil)

	default:
		s.renderBrowserMethodNotAllowed(w, "GET, POST")
	}
}

func (s *Server) handleResetVerify(w http.ResponseWriter, r *http.Request, reqID string) {
	if s.cfg.HidePasswordReset {
		writeHTML(w, http.StatusForbidden, ui.RenderResetUnavailablePage(s.renderCtx()), ui.BuildHTMLSecurityHeaders(), nil)
		return
	}
	sess, err := s.requireSession(r)
	if err != nil {
		s.logger.ErrorContext(r.Context(), "load auth session failed", "request_id", reqID, "err", err)
		s.renderBrowserUnavailable(w, "/reset", "Back to password reset")
		return
	}
	if sess == nil {
		writeHTML(w, http.StatusBadRequest, ui.RenderSessionExpiredPage(s.renderCtx()), ui.BuildHTMLSecurityHeaders(), nil)
		return
	}
	if r.Method != http.MethodPost {
		s.renderBrowserMethodNotAllowed(w, "POST")
		return
	}
	if ui.IsCrossOriginPost(r, s.cfg.PublicIssuerURL) {
		writeHTML(w, http.StatusForbidden, ui.RenderCrossOriginForbiddenPage(s.renderCtx()), ui.BuildHTMLSecurityHeaders(), nil)
		return
	}
	ip := s.resolveClientIP(r)
	if retry := s.checkRateLimit("resetVerify", "ip", ip); retry > 0 {
		s.metrics.RecordDecision("deny")
		s.metrics.RecordFailure("password", "rate_limited")
		writeHTML(w, http.StatusTooManyRequests, ui.RenderResetPage(s.renderCtx(), "", "Too many verification attempts. Please try again shortly."), ui.BuildHTMLSecurityHeaders(), map[string]string{"Retry-After": strconv.Itoa(retry)})
		return
	}
	form, ok := parseFormBody(r)
	if !ok {
		writeHTML(w, http.StatusBadRequest, ui.RenderResetPage(s.renderCtx(), "", "Invalid form submission."), ui.BuildHTMLSecurityHeaders(), nil)
		return
	}
	email := store.NormalizeEmail(form.Get("email"))
	code := strings.TrimSpace(form.Get("code"))
	password := form.Get("password")
	confirm := form.Get("confirm")

	if retry := s.checkRateLimit("resetVerify", "email", email); retry > 0 {
		s.metrics.RecordDecision("deny")
		s.metrics.RecordFailure("password", "rate_limited")
		writeHTML(w, http.StatusTooManyRequests, ui.RenderResetVerifyPage(s.renderCtx(), email, "Too many verification attempts. Please try again shortly."), ui.BuildHTMLSecurityHeaders(), map[string]string{"Retry-After": strconv.Itoa(retry)})
		return
	}
	if len(password) < crypto.MinPasswordLength {
		writeHTML(w, http.StatusBadRequest, ui.RenderResetVerifyPage(s.renderCtx(), email, "Password must be at least 8 characters."), ui.BuildHTMLSecurityHeaders(), nil)
		return
	}
	if len(password) > crypto.MaxPasswordLength {
		writeHTML(w, http.StatusBadRequest, ui.RenderResetVerifyPage(s.renderCtx(), email, fmt.Sprintf("Password must be at most %d characters.", crypto.MaxPasswordLength)), ui.BuildHTMLSecurityHeaders(), nil)
		return
	}
	if password != confirm {
		writeHTML(w, http.StatusBadRequest, ui.RenderResetVerifyPage(s.renderCtx(), email, "Passwords do not match."), ui.BuildHTMLSecurityHeaders(), nil)
		return
	}
	claimed, err := s.store.ClaimVerificationAttempt(r.Context(), store.PurposeReset, email, sess.ID, maxVerificationAttempts)
	if err != nil {
		s.logger.ErrorContext(r.Context(), "claim reset code failed", "request_id", reqID, "err", err)
		s.renderBrowserUnavailable(w, "/reset", "Back to password reset")
		return
	}
	if claimed == nil {
		s.metrics.RecordDecision("deny")
		s.metrics.RecordFailure("password", "invalid_code")
		writeHTML(w, http.StatusBadRequest, ui.RenderResetVerifyPage(s.renderCtx(), email, "Reset code expired or too many attempts. Request a new code below."), ui.BuildHTMLSecurityHeaders(), nil)
		return
	}
	if !crypto.ConstantTimeEqual(crypto.SHA256Hex(code), claimed.CodeHash) {
		s.metrics.RecordDecision("deny")
		s.metrics.RecordFailure("password", "invalid_code")
		writeHTML(w, http.StatusBadRequest, ui.RenderResetVerifyPage(s.renderCtx(), email, "Invalid reset code."), ui.BuildHTMLSecurityHeaders(), nil)
		return
	}
	pwHash, err := crypto.HashPasswordContext(r.Context(), password)
	if err != nil {
		s.renderBrowserUnavailable(w, "/reset", "Back to password reset")
		return
	}
	updated, err := s.store.CompletePasswordResetAtomic(r.Context(), claimed.ID, email, pwHash)
	if err != nil {
		s.logger.ErrorContext(r.Context(), "complete password reset failed", "request_id", reqID, "err", err)
		s.renderBrowserUnavailable(w, "/reset", "Back to password reset")
		return
	}
	if !updated {
		s.metrics.RecordDecision("deny")
		s.metrics.RecordFailure("password", "invalid_code")
		writeHTML(w, http.StatusBadRequest, ui.RenderResetVerifyPage(s.renderCtx(), email, "Reset code is no longer valid. Request a new code below."), ui.BuildHTMLSecurityHeaders(), nil)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Location", "/login?reset=1")
	w.WriteHeader(http.StatusFound)
}

func (s *Server) handleInvite(w http.ResponseWriter, r *http.Request, token, reqID string) {
	secHeaders := ui.BuildHTMLSecurityHeaders()
	renderInvalid := func() {
		writeHTML(w, http.StatusGone, ui.RenderInviteUnavailablePage(s.renderCtx()), secHeaders, nil)
	}
	renderUnlockedUnavailable := func() {
		writeHTML(w, http.StatusServiceUnavailable, ui.RenderInviteEmailVerificationUnavailablePage(s.renderCtx()), secHeaders, nil)
	}

	switch r.Method {
	case http.MethodGet:
		ip := s.resolveClientIP(r)
		if retry := s.checkRateLimit("invite", "ip", ip); retry > 0 {
			s.metrics.RecordDecision("deny")
			s.metrics.RecordFailure("invite", "rate_limited")
			writeHTML(w, http.StatusTooManyRequests,
				ui.RenderErrorPage(s.renderCtx(), "Too Many Requests", "Too many attempts", "Please wait a moment before trying this invite link again.", "", ""),
				secHeaders, map[string]string{"Retry-After": strconv.Itoa(retry)})
			return
		}
		inv, err := s.store.FindValidInvite(r.Context(), token)
		if err != nil {
			s.logger.ErrorContext(r.Context(), "lookup invite failed", "request_id", reqID, "err", err)
			s.renderBrowserUnavailable(w, "", "")
			return
		}
		if inv == nil {
			renderInvalid()
			return
		}
		if inv.Email == "" && !s.cfg.DevMode && !s.cfg.SMTP.Configured() {
			renderUnlockedUnavailable()
			return
		}
		writeHTML(w, http.StatusOK, ui.RenderInviteFormPage(s.renderCtx(), inv.Email, inv.Email, ""), secHeaders, nil)

	case http.MethodPost:
		if ui.IsCrossOriginPost(r, s.cfg.PublicIssuerURL) {
			writeHTML(w, http.StatusForbidden, ui.RenderCrossOriginForbiddenPage(s.renderCtx()), secHeaders, nil)
			return
		}
		ip := s.resolveClientIP(r)
		form, ok := parseFormBody(r)
		if ok && form.Get("step") == "verify" {
			s.handleUnlockedInviteVerify(w, r, token, ip, form, secHeaders, reqID)
			return
		}
		if retry := s.checkRateLimit("invite", "ip", ip); retry > 0 {
			s.metrics.RecordDecision("deny")
			s.metrics.RecordFailure("invite", "rate_limited")
			writeHTML(w, http.StatusTooManyRequests,
				ui.RenderErrorPage(s.renderCtx(), "Too Many Requests", "Too many attempts", "Too many invite attempts. Please try again shortly.", "", ""),
				secHeaders, map[string]string{"Retry-After": strconv.Itoa(retry)})
			return
		}
		inv, err := s.store.FindValidInvite(r.Context(), token)
		if err != nil {
			s.logger.ErrorContext(r.Context(), "lookup invite failed", "request_id", reqID, "err", err)
			s.renderBrowserUnavailable(w, "", "")
			return
		}
		if inv == nil {
			renderInvalid()
			return
		}
		if inv.Email == "" && !s.cfg.DevMode && !s.cfg.SMTP.Configured() {
			renderUnlockedUnavailable()
			return
		}
		if !ok {
			writeHTML(w, http.StatusBadRequest, ui.RenderInviteFormPage(s.renderCtx(), inv.Email, inv.Email, "Invalid form submission."), secHeaders, nil)
			return
		}
		submittedEmail := store.NormalizeEmail(form.Get("email"))
		email := submittedEmail
		if inv.Email != "" {
			email = store.NormalizeEmail(inv.Email)
		}
		password := form.Get("password")
		confirm := form.Get("confirm")

		if !store.IsValidEmail(email) {
			writeHTML(w, http.StatusBadRequest, ui.RenderInviteFormPage(s.renderCtx(), inv.Email, submittedEmail, "Please enter a valid email address."), secHeaders, nil)
			return
		}
		if retry := s.checkRateLimit("invite", "email", email); retry > 0 {
			s.metrics.RecordDecision("deny")
			s.metrics.RecordFailure("invite", "rate_limited")
			writeHTML(w, http.StatusTooManyRequests, ui.RenderInviteFormPage(s.renderCtx(), inv.Email, email, "Too many invite attempts. Please try again shortly."), secHeaders, map[string]string{"Retry-After": strconv.Itoa(retry)})
			return
		}
		if len(password) < crypto.MinPasswordLength {
			writeHTML(w, http.StatusBadRequest, ui.RenderInviteFormPage(s.renderCtx(), inv.Email, email, "Password must be at least 8 characters."), secHeaders, nil)
			return
		}
		if len(password) > crypto.MaxPasswordLength {
			writeHTML(w, http.StatusBadRequest, ui.RenderInviteFormPage(s.renderCtx(), inv.Email, email, fmt.Sprintf("Password must be at most %d characters.", crypto.MaxPasswordLength)), secHeaders, nil)
			return
		}
		if password != confirm {
			writeHTML(w, http.StatusBadRequest, ui.RenderInviteFormPage(s.renderCtx(), inv.Email, email, "Passwords do not match."), secHeaders, nil)
			return
		}
		if _, exists, err := s.store.GetPasswordHash(r.Context(), email); err != nil {
			s.logger.ErrorContext(r.Context(), "check invite email failed", "request_id", reqID, "err", err)
			s.renderBrowserUnavailable(w, "", "")
			return
		} else if exists {
			writeHTML(w, http.StatusConflict, ui.RenderInviteFormPage(s.renderCtx(), inv.Email, email, "An account with this email already exists. Try signing in."), secHeaders, nil)
			return
		}

		pwHash, err := crypto.HashPasswordContext(r.Context(), password)
		if err != nil {
			s.renderBrowserUnavailable(w, "", "")
			return
		}

		if inv.Email == "" {
			code, err := crypto.GenerateSixDigitCode()
			if err != nil {
				s.renderBrowserInternalError(w, "", "")
				return
			}
			challenge, err := crypto.RandomToken(32)
			if err != nil {
				s.renderBrowserInternalError(w, "", "")
				return
			}
			codeID, err := s.store.CreateVerificationCode(r.Context(), store.VerificationCode{
				Purpose:      store.PurposeInvite,
				Email:        email,
				InviteID:     inv.ID,
				CodeHash:     crypto.SHA256Hex(code + ":" + challenge),
				PasswordHash: pwHash,
				ExpiresAt:    time.Now().Add(verificationCodeTTL),
			})
			if err != nil {
				if errors.Is(err, store.ErrInviteInvalid) {
					renderInvalid()
					return
				}
				s.logger.ErrorContext(r.Context(), "create invite verification code failed", "request_id", reqID, "err", err)
				s.renderBrowserUnavailable(w, "", "")
				return
			}
			if err := s.sendCode(r.Context(), email, code); err != nil {
				s.consumeCodeBestEffort(r.Context(), codeID)
				var deliveryErr *ui.ErrEmailDelivery
				if errors.As(err, &deliveryErr) {
					writeHTML(w, http.StatusServiceUnavailable, ui.RenderInviteFormPage(s.renderCtx(), "", email, deliveryErr.ClientMessage), secHeaders, nil)
					return
				}
				s.renderBrowserInternalError(w, "", "")
				return
			}
			http.SetCookie(w, buildInviteVerifyCookie(challenge, s.isSecure(r)))
			writeHTML(w, http.StatusOK, ui.RenderInviteVerifyPage(s.renderCtx(), email, ""), secHeaders, nil)
			return
		}

		status, _, _, err := s.store.RedeemInvite(r.Context(), token, email, pwHash)
		if err != nil {
			s.logger.ErrorContext(r.Context(), "redeem invite failed", "request_id", reqID, "err", err)
			s.renderBrowserUnavailable(w, "", "")
			return
		}
		switch status {
		case store.RedeemOK:
			s.renderInviteSuccess(w, email, secHeaders)
		case store.RedeemConflict:
			writeHTML(w, http.StatusConflict, ui.RenderInviteFormPage(s.renderCtx(), inv.Email, email, "An account with this email already exists. Try signing in."), secHeaders, nil)
		default:
			renderInvalid()
		}

	default:
		s.renderBrowserMethodNotAllowed(w, "GET, POST")
	}
}

func (s *Server) handleUnlockedInviteVerify(w http.ResponseWriter, r *http.Request, token, ip string, form url.Values, secHeaders map[string]string, reqID string) {
	if retry := s.checkRateLimit("inviteVerify", "ip", ip); retry > 0 {
		s.metrics.RecordDecision("deny")
		s.metrics.RecordFailure("invite", "rate_limited")
		writeHTML(w, http.StatusTooManyRequests,
			ui.RenderErrorPage(s.renderCtx(), "Too Many Requests", "Too many attempts", "Too many verification attempts. Please try again shortly.", "", ""),
			secHeaders, map[string]string{"Retry-After": strconv.Itoa(retry)})
		return
	}
	inv, err := s.store.FindValidInvite(r.Context(), token)
	if err != nil {
		s.logger.ErrorContext(r.Context(), "lookup invite failed", "request_id", reqID, "err", err)
		s.renderBrowserUnavailable(w, "", "")
		return
	}
	if inv == nil {
		writeHTML(w, http.StatusGone, ui.RenderInviteUnavailablePage(s.renderCtx()), secHeaders, nil)
		return
	}
	if inv.Email != "" {
		writeHTML(w, http.StatusBadRequest, ui.RenderInviteFormPage(s.renderCtx(), inv.Email, inv.Email, "Invalid form submission."), secHeaders, nil)
		return
	}
	if !s.cfg.DevMode && !s.cfg.SMTP.Configured() {
		writeHTML(w, http.StatusServiceUnavailable, ui.RenderInviteEmailVerificationUnavailablePage(s.renderCtx()), secHeaders, nil)
		return
	}

	email := store.NormalizeEmail(form.Get("email"))
	code := strings.TrimSpace(form.Get("code"))
	if !store.IsValidEmail(email) {
		writeHTML(w, http.StatusBadRequest, ui.RenderInviteFormPage(s.renderCtx(), "", email, "Please enter a valid email address."), secHeaders, nil)
		return
	}
	if retry := s.checkRateLimit("inviteVerify", "email", email); retry > 0 {
		s.metrics.RecordDecision("deny")
		s.metrics.RecordFailure("invite", "rate_limited")
		writeHTML(w, http.StatusTooManyRequests, ui.RenderInviteVerifyPage(s.renderCtx(), email, "Too many verification attempts. Please try again shortly."), secHeaders, map[string]string{"Retry-After": strconv.Itoa(retry)})
		return
	}
	challengeCookie, err := r.Cookie(inviteVerifyCookieName(s.isSecure(r)))
	if err != nil || challengeCookie.Value == "" {
		s.metrics.RecordDecision("deny")
		s.metrics.RecordFailure("invite", "invalid_code")
		writeHTML(w, http.StatusBadRequest, ui.RenderInviteVerifyPage(s.renderCtx(), email, "Verification code expired or invalid. Request a new code below."), secHeaders, nil)
		return
	}

	claimed, err := s.store.ClaimVerificationAttempt(r.Context(), store.PurposeInvite, email, inv.ID, maxVerificationAttempts)
	if err != nil {
		s.logger.ErrorContext(r.Context(), "claim invite verification code failed", "request_id", reqID, "err", err)
		s.renderBrowserUnavailable(w, "", "")
		return
	}
	if claimed == nil {
		s.metrics.RecordDecision("deny")
		s.metrics.RecordFailure("invite", "invalid_code")
		writeHTML(w, http.StatusBadRequest, ui.RenderInviteVerifyPage(s.renderCtx(), email, "Verification code expired or too many attempts. Request a new code below."), secHeaders, nil)
		return
	}
	if !crypto.ConstantTimeEqual(crypto.SHA256Hex(code+":"+challengeCookie.Value), claimed.CodeHash) {
		s.metrics.RecordDecision("deny")
		s.metrics.RecordFailure("invite", "invalid_code")
		writeHTML(w, http.StatusBadRequest, ui.RenderInviteVerifyPage(s.renderCtx(), email, "Invalid verification code."), secHeaders, nil)
		return
	}
	if claimed.PasswordHash == "" {
		writeHTML(w, http.StatusBadRequest, ui.RenderInviteVerifyPage(s.renderCtx(), email, "Verification code is no longer valid. Request a new code below."), secHeaders, nil)
		return
	}

	status, _, _, err := s.store.RedeemInviteWithCode(r.Context(), token, claimed.ID, email, claimed.PasswordHash)
	if err != nil {
		s.logger.ErrorContext(r.Context(), "redeem unlocked invite failed", "request_id", reqID, "err", err)
		s.renderBrowserUnavailable(w, "", "")
		return
	}
	switch status {
	case store.RedeemOK:
		http.SetCookie(w, clearInviteVerifyCookie(s.isSecure(r)))
		s.renderInviteSuccess(w, email, secHeaders)
	case store.RedeemCodeInvalid:
		s.metrics.RecordDecision("deny")
		s.metrics.RecordFailure("invite", "invalid_code")
		writeHTML(w, http.StatusBadRequest, ui.RenderInviteVerifyPage(s.renderCtx(), email, "Verification code is no longer valid. Request a new code below."), secHeaders, nil)
	case store.RedeemConflict:
		writeHTML(w, http.StatusConflict, ui.RenderInviteFormPage(s.renderCtx(), "", email, "An account with this email already exists. Try signing in."), secHeaders, nil)
	default:
		writeHTML(w, http.StatusGone, ui.RenderInviteUnavailablePage(s.renderCtx()), secHeaders, nil)
	}
}

func (s *Server) renderInviteSuccess(w http.ResponseWriter, email string, secHeaders map[string]string) {
	s.metrics.RecordDecision("allow")
	s.metrics.RecordSuccess("invite")
	continueOrigin := ""
	if len(s.cfg.AllowedOrigins) > 0 {
		continueOrigin = s.cfg.AllowedOrigins[0]
	}
	writeHTML(w, http.StatusOK, ui.RenderInviteSuccessPage(s.renderCtx(), email, continueOrigin), secHeaders, nil)
}

func (s *Server) completeAuthorization(w http.ResponseWriter, r *http.Request, sess *store.AuthSession, email, reqID string) {
	consumed, err := s.store.ConsumeSession(r.Context(), sess.ID)
	if err != nil {
		s.logger.ErrorContext(r.Context(), "consume auth session failed", "request_id", reqID, "err", err)
		s.renderBrowserUnavailable(w, "/login", "Back to sign in")
		return
	}
	if !consumed {
		writeHTML(w, http.StatusBadRequest, ui.RenderSessionExpiredPage(s.renderCtx()), ui.BuildHTMLSecurityHeaders(), nil)
		return
	}
	user, err := s.store.GetOrCreateUser(r.Context(), "password", email)
	if err != nil {
		s.logger.ErrorContext(r.Context(), "get or create user failed", "request_id", reqID, "err", err)
		s.renderBrowserUnavailable(w, "/login", "Back to sign in")
		return
	}
	rawCode, err := crypto.RandomToken(32)
	if err != nil {
		s.renderBrowserInternalError(w, "/login", "Back to sign in")
		return
	}
	if err := s.store.CreateAuthCode(r.Context(), store.AuthCode{
		CodeHash:            crypto.SHA256Hex(rawCode),
		UserID:              user.ID,
		Email:               email,
		EmailVerified:       user.EmailVerified,
		ClientID:            sess.ClientID,
		RedirectURI:         sess.RedirectURI,
		Audience:            sess.Audience,
		Scope:               sess.Scope,
		Nonce:               sess.Nonce,
		CodeChallenge:       sess.CodeChallenge,
		CodeChallengeMethod: sess.CodeChallengeMethod,
		ExpiresAt:           time.Now().Add(authCodeTTL),
	}); err != nil {
		s.logger.ErrorContext(r.Context(), "create auth code failed", "request_id", reqID, "err", err)
		s.renderBrowserUnavailable(w, "/login", "Back to sign in")
		return
	}

	s.metrics.RecordDecision("allow")
	s.metrics.RecordSuccess("password")
	s.logger.InfoContext(r.Context(), "authentication successful", "provider", "password", "user_id", user.ID, "request_id", reqID)

	target, err := url.Parse(sess.RedirectURI)
	if err != nil {
		s.renderBrowserInternalError(w, "", "")
		return
	}
	q := target.Query()
	q.Set("code", rawCode)
	if sess.State != "" {
		q.Set("state", sess.State)
	}
	target.RawQuery = q.Encode()

	http.SetCookie(w, clearSessionCookie(s.isSecure(r)))
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Location", target.String())
	w.WriteHeader(http.StatusFound)
}
