package ui

import (
	"fmt"
	"strings"

	"github.com/plat5dev/auth/config"
	"github.com/plat5dev/auth/crypto"
)

// RenderContext carries shared branding and feature flags for hosted auth pages.
type RenderContext struct {
	DisplayName       string
	Theme             config.Theme
	DisableSignup     bool
	HidePasswordReset bool
}

func errBanner(msg string) string {
	if msg == "" {
		return ""
	}
	return fmt.Sprintf(`<div class="err">%s</div>`, EscapeHTML(msg))
}

func okBanner(msg string) string {
	if msg == "" {
		return ""
	}
	return fmt.Sprintf(`<div class="ok">%s</div>`, EscapeHTML(msg))
}

// RenderErrorPage renders a styled hosted HTML error page for browser 4xx/5xx responses.
func RenderErrorPage(rc RenderContext, title, heading, message, backHref, backLabel string) string {
	linkHTML := ""
	if backHref != "" && backLabel != "" {
		linkHTML = fmt.Sprintf(`<div class="links"><a href="%s">%s</a></div>`, EscapeHTML(backHref), EscapeHTML(backLabel))
	}
	return RenderAuthPage(PageOptions{
		Title:       title,
		DisplayName: rc.DisplayName,
		Theme:       rc.Theme,
		Body: fmt.Sprintf(`<h1>%s</h1><p>%s</p>%s`,
			EscapeHTML(heading), EscapeHTML(message), linkHTML),
	})
}

func RenderSessionExpiredPage(rc RenderContext) string {
	return RenderErrorPage(rc,
		"Session expired",
		"Sign-in session expired",
		"Your sign-in link or session is missing or has expired. Return to the application and start signing in again.",
		"", "",
	)
}

func RenderCrossOriginForbiddenPage(rc RenderContext) string {
	return RenderErrorPage(rc,
		"Forbidden",
		"Request rejected",
		"Cross-origin form submissions are not allowed.",
		"", "",
	)
}

func RenderSignupDisabledPage(rc RenderContext) string {
	return RenderErrorPage(rc,
		"Registration Disabled",
		"Registration is invite-only",
		fmt.Sprintf("Self-service sign-up is disabled for %s. Contact your administrator for an invite link, or sign in with an existing account.", rc.DisplayName),
		"/login", "Back to sign in",
	)
}

func RenderResetUnavailablePage(rc RenderContext) string {
	return RenderErrorPage(rc,
		"Password Reset Unavailable",
		"Password reset unavailable",
		fmt.Sprintf("Email delivery is not configured for %s. Contact an administrator to reset your password.", rc.DisplayName),
		"/login", "Back to sign in",
	)
}

func RenderInviteUnavailablePage(rc RenderContext) string {
	return RenderErrorPage(rc,
		"Invalid Invite",
		"Invite link unavailable",
		"This invite link is invalid, has already been used, or has expired. Ask an administrator for a new one.",
		"", "",
	)
}

func RenderInviteSuccessPage(rc RenderContext, email, continueOrigin string) string {
	continueLink := ""
	if continueOrigin != "" {
		continueLink = fmt.Sprintf(`<a class="btn" href="%s">Continue to %s</a>`, EscapeHTML(continueOrigin), EscapeHTML(rc.DisplayName))
	}
	return RenderAuthPage(PageOptions{
		Title:       "Account Created",
		DisplayName: rc.DisplayName,
		Theme:       rc.Theme,
		Body: fmt.Sprintf(`<h1>Account ready</h1>
			<div class="ok">Your account for <strong>%s</strong> is active. You can now sign in with your password.</div>
			%s`, EscapeHTML(email), continueLink),
	})
}

func RenderLoginPage(rc RenderContext, email, errMsg, notice string) string {
	var links []string
	if !rc.DisableSignup {
		links = append(links, `<a href="/register">Create account</a>`)
	}
	if !rc.HidePasswordReset {
		links = append(links, `<a href="/reset">Forgot password?</a>`)
	}
	linksHTML := ""
	if len(links) > 0 {
		linksHTML = `<div class="links">` + strings.Join(links, "") + `</div>`
	}
	return RenderAuthPage(PageOptions{
		Title:       "Sign in",
		DisplayName: rc.DisplayName,
		Theme:       rc.Theme,
		Body: fmt.Sprintf(`
			<h1>Sign in to %s</h1>
			<p>Enter your email and password to continue.</p>
			%s%s
			<form method="POST" action="/login">
				<label>Email<input type="email" name="email" required maxlength="254" autocomplete="email" value="%s" /></label>
				<label>Password<input type="password" name="password" required maxlength="%d" autocomplete="current-password" /></label>
				<button type="submit">Sign in</button>
			</form>
			%s`,
			EscapeHTML(rc.DisplayName), okBanner(notice), errBanner(errMsg), EscapeHTML(email), crypto.MaxPasswordLength, linksHTML),
	})
}

func RenderRegisterPage(rc RenderContext, email, errMsg string) string {
	return RenderAuthPage(PageOptions{
		Title:       "Create account",
		DisplayName: rc.DisplayName,
		Theme:       rc.Theme,
		Body: fmt.Sprintf(`
			<h1>Create your %s account</h1>
			<p>We&apos;ll send a 6-digit verification code to confirm your email.</p>
			%s
			<form method="POST" action="/register">
				<label>Email<input type="email" name="email" required maxlength="254" autocomplete="email" value="%s" /></label>
				<label>Password (min 8 characters)<input type="password" name="password" required minlength="%d" maxlength="%d" autocomplete="new-password" /></label>
				<label>Confirm password<input type="password" name="confirm" required minlength="%d" maxlength="%d" autocomplete="new-password" /></label>
				<button type="submit">Continue</button>
			</form>
			<div class="links"><a href="/login">Already have an account? Sign in</a></div>`,
			EscapeHTML(rc.DisplayName), errBanner(errMsg), EscapeHTML(email),
			crypto.MinPasswordLength, crypto.MaxPasswordLength, crypto.MinPasswordLength, crypto.MaxPasswordLength),
	})
}

func RenderRegisterVerifyPage(rc RenderContext, email, errMsg string) string {
	return RenderAuthPage(PageOptions{
		Title:       "Verify email",
		DisplayName: rc.DisplayName,
		Theme:       rc.Theme,
		Body: fmt.Sprintf(`
			<h1>Check your email</h1>
			<p>Enter the 6-digit verification code sent to <strong>%s</strong>.</p>
			%s
			<form method="POST" action="/register/verify">
				<input type="hidden" name="email" value="%s" />
				<label>Verification code<input type="text" name="code" required inputmode="numeric" pattern="[0-9]{6}" autocomplete="one-time-code" autofocus /></label>
				<button type="submit">Verify and continue</button>
			</form>
			<div class="links"><a href="/register">Request a new code</a><a href="/login">Back to sign in</a></div>`,
			EscapeHTML(email), errBanner(errMsg), EscapeHTML(email)),
	})
}

func RenderResetPage(rc RenderContext, email, errMsg string) string {
	return RenderAuthPage(PageOptions{
		Title:       "Reset password",
		DisplayName: rc.DisplayName,
		Theme:       rc.Theme,
		Body: fmt.Sprintf(`
			<h1>Reset your password</h1>
			<p>Enter your email address and we&apos;ll send a 6-digit reset code.</p>
			%s
			<form method="POST" action="/reset">
				<label>Email<input type="email" name="email" required maxlength="254" autocomplete="email" value="%s" /></label>
				<button type="submit">Send reset code</button>
			</form>
			<div class="links"><a href="/login">Back to sign in</a></div>`,
			errBanner(errMsg), EscapeHTML(email)),
	})
}

func RenderResetVerifyPage(rc RenderContext, email, errMsg string) string {
	return RenderAuthPage(PageOptions{
		Title:       "Choose a new password",
		DisplayName: rc.DisplayName,
		Theme:       rc.Theme,
		Body: fmt.Sprintf(`
			<h1>Choose a new password</h1>
			<p>If an account exists for <strong>%s</strong>, we sent a 6-digit code.</p>
			%s
			<form method="POST" action="/reset/verify">
				<input type="hidden" name="email" value="%s" />
				<label>Reset code<input type="text" name="code" required inputmode="numeric" pattern="[0-9]{6}" autocomplete="one-time-code" autofocus /></label>
				<label>New password (min 8 characters)<input type="password" name="password" required minlength="%d" maxlength="%d" autocomplete="new-password" /></label>
				<label>Confirm new password<input type="password" name="confirm" required minlength="%d" maxlength="%d" autocomplete="new-password" /></label>
				<button type="submit">Update password</button>
			</form>
			<div class="links"><a href="/reset">Request a new code</a><a href="/login">Back to sign in</a></div>`,
			EscapeHTML(email), errBanner(errMsg), EscapeHTML(email),
			crypto.MinPasswordLength, crypto.MaxPasswordLength, crypto.MinPasswordLength, crypto.MaxPasswordLength),
	})
}

func RenderInviteFormPage(rc RenderContext, lockedEmail, emailVal, errMsg string) string {
	readonlyAttr := ""
	if lockedEmail != "" {
		readonlyAttr = "readonly"
	}
	return RenderAuthPage(PageOptions{
		Title:       "Accept Invite",
		DisplayName: rc.DisplayName,
		Theme:       rc.Theme,
		Body: fmt.Sprintf(`
			<h1>You&apos;re invited to %s</h1>
			<p>Choose a password to activate your account. This invite link can only be used once.</p>
			%s
			<form method="POST">
				<label>Email<input type="email" name="email" required maxlength="254" autocomplete="email" value="%s" %s /></label>
				<label>Password (min 8 characters)<input type="password" name="password" required minlength="%d" maxlength="%d" autocomplete="new-password" /></label>
				<label>Confirm password<input type="password" name="confirm" required minlength="%d" maxlength="%d" autocomplete="new-password" /></label>
				<button type="submit">Create account</button>
			</form>`,
			EscapeHTML(rc.DisplayName), errBanner(errMsg), EscapeHTML(emailVal), readonlyAttr,
			crypto.MinPasswordLength, crypto.MaxPasswordLength, crypto.MinPasswordLength, crypto.MaxPasswordLength),
	})
}
