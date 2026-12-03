package ui

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/smtp"
	"strings"
	"time"

	"github.com/plat5dev/auth/config"
	"github.com/plat5dev/auth/telemetry"
)

const (
	smtpDialTimeout    = 10 * time.Second
	smtpSessionTimeout = 30 * time.Second
)

// ErrEmailDelivery indicates a transient or SMTP delivery failure.
type ErrEmailDelivery struct {
	ClientMessage string
	Cause         error
}

func (e *ErrEmailDelivery) Error() string {
	if e.Cause != nil {
		return fmt.Sprintf("%s: %v", e.ClientMessage, e.Cause)
	}
	return e.ClientMessage
}

func (e *ErrEmailDelivery) Unwrap() error { return e.Cause }

// CodeSender delivers a 6-digit verification code to an email address.
type CodeSender func(ctx context.Context, email, code string) error

// NewCodeSender builds the runtime verification code dispatcher:
//   - SMTP fully configured -> send via SMTP
//   - SMTP incomplete + AUTH_DEV_MODE=true -> log code at INFO level (local dev only)
//   - otherwise -> return ErrEmailDelivery without logging the code
func NewCodeSender(cfg config.SMTPConfig, displayName string, devMode bool, logger *slog.Logger, metrics *telemetry.Metrics) CodeSender {
	return func(ctx context.Context, email, code string) error {
		if cfg.Configured() {
			subject, text := VerificationEmail(displayName, code)
			if err := sendSMTP(ctx, cfg, email, subject, text); err != nil {
				logger.ErrorContext(ctx, "password challenge dispatch failed", "delivery_method", "email", "err", err)
				return &ErrEmailDelivery{
					ClientMessage: "Could not send verification email. Please try again shortly.",
					Cause:         err,
				}
			}
			metrics.RecordPasswordCode("email")
			logger.InfoContext(ctx, "password challenge dispatched", "delivery_method", "email")
			return nil
		}
		if devMode {
			// AUTH_DEV_MODE only: lets local dev sign in without SMTP.
			metrics.RecordPasswordCode("log")
			logger.InfoContext(ctx, "password challenge dispatched", "delivery_method", "log", "code", code)
			return nil
		}
		return &ErrEmailDelivery{
			ClientMessage: "Email delivery is not configured. Contact an administrator.",
			Cause:         errors.New("SMTP not configured"),
		}
	}
}

func sendSMTP(ctx context.Context, cfg config.SMTPConfig, to, subject, body string) error {
	addr := net.JoinHostPort(cfg.Host, fmt.Sprintf("%d", cfg.Port))
	tlsCfg := &tls.Config{
		ServerName:         cfg.Host,
		InsecureSkipVerify: cfg.TLSInsecure, //nolint:gosec // explicit opt-in via SMTP_TLS_INSECURE
		MinVersion:         tls.VersionTLS12,
	}

	dialer := &net.Dialer{Timeout: smtpDialTimeout}
	var conn net.Conn
	var err error
	if cfg.Port == 465 {
		tlsDialer := &tls.Dialer{NetDialer: dialer, Config: tlsCfg}
		conn, err = tlsDialer.DialContext(ctx, "tcp", addr)
	} else {
		conn, err = dialer.DialContext(ctx, "tcp", addr)
	}
	if err != nil {
		return fmt.Errorf("smtp dial %s: %w", addr, err)
	}
	defer func() { _ = conn.Close() }()

	deadline := time.Now().Add(smtpSessionTimeout)
	if ctxDeadline, ok := ctx.Deadline(); ok && ctxDeadline.Before(deadline) {
		deadline = ctxDeadline
	}
	_ = conn.SetDeadline(deadline)

	// Abort any blocked SMTP read/write immediately if ctx is cancelled.
	stopCancel := context.AfterFunc(ctx, func() {
		_ = conn.SetDeadline(time.Now())
	})
	defer stopCancel()

	client, err := smtp.NewClient(conn, cfg.Host)
	if err != nil {
		return fmt.Errorf("smtp client: %w", err)
	}
	defer func() { _ = client.Close() }()

	if cfg.Port != 465 {
		if ok, _ := client.Extension("STARTTLS"); ok {
			if err := client.StartTLS(tlsCfg); err != nil {
				return fmt.Errorf("smtp starttls: %w", err)
			}
		} else if !cfg.TLSInsecure {
			return errors.New("smtp server does not support STARTTLS (set SMTP_TLS_INSECURE=true for plaintext local relays)")
		}
	}

	if cfg.User != "" && cfg.Pass != "" {
		if ok, _ := client.Extension("AUTH"); ok {
			auth := smtp.PlainAuth("", cfg.User, cfg.Pass, cfg.Host)
			if err := client.Auth(auth); err != nil {
				return fmt.Errorf("smtp auth: %w", err)
			}
		}
	}

	cleanFrom := sanitizeHeader(cfg.From)
	cleanTo := sanitizeHeader(to)
	cleanSubj := sanitizeHeader(subject)

	if err := client.Mail(cleanFrom); err != nil {
		return fmt.Errorf("smtp MAIL FROM: %w", err)
	}
	if err := client.Rcpt(cleanTo); err != nil {
		return fmt.Errorf("smtp RCPT TO: %w", err)
	}
	w, err := client.Data()
	if err != nil {
		return fmt.Errorf("smtp DATA: %w", err)
	}
	msg := fmt.Sprintf("From: %s\r\nTo: %s\r\nSubject: %s\r\nMIME-Version: 1.0\r\nContent-Type: text/plain; charset=utf-8\r\n\r\n%s\r\n",
		cleanFrom, cleanTo, cleanSubj, body)
	if _, err := w.Write([]byte(msg)); err != nil {
		return fmt.Errorf("smtp write: %w", err)
	}
	if err := w.Close(); err != nil {
		return fmt.Errorf("smtp finish: %w", err)
	}
	return client.Quit()
}

func sanitizeHeader(s string) string {
	return strings.NewReplacer("\r", "", "\n", "").Replace(strings.TrimSpace(s))
}
