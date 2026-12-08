package ui

import (
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/plat5dev/auth/config"
)

func TestRateLimiterEvictionPreservesThrottledKeys(t *testing.T) {
	now := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	rl := NewMemoryRateLimiter(4)
	rl.now = func() time.Time { return now }

	// Fill attacker's bucket to throttle limit (2/min).
	if !rl.Consume("login:ip:attacker", 2, time.Minute).Allowed {
		t.Fatal("1st attempt should pass")
	}
	if !rl.Consume("login:ip:attacker", 2, time.Minute).Allowed {
		t.Fatal("2nd attempt should pass")
	}
	if rl.Consume("login:ip:attacker", 2, time.Minute).Allowed {
		t.Fatal("3rd attempt should be throttled")
	}

	// Flood 20 distinct non-throttled keys: eviction must NEVER drop the throttled attacker bucket (A4-3).
	for i := range 20 {
		now = now.Add(time.Millisecond)
		key := fmt.Sprintf("login:ip:flood-%d", i)
		if !rl.Consume(key, 2, time.Minute).Allowed {
			t.Fatalf("flood key %d should pass", i)
		}
	}

	// Attacker must STILL be throttled.
	if res := rl.Consume("login:ip:attacker", 2, time.Minute); res.Allowed {
		t.Fatal("throttled attacker bucket was evicted by flood")
	}

	// Once the window expires, attacker is allowed again.
	now = now.Add(2 * time.Minute)
	if !rl.Consume("login:ip:attacker", 2, time.Minute).Allowed {
		t.Fatal("expected attacker allowed after window expiry")
	}
}

func TestRenderAuthPageSanitizesStyleBreakoutAndVerifyLinks(t *testing.T) {
	theme := config.DefaultTheme("Plat5")
	theme.CSS = `body{} </STYLE><script>alert(1)</script>`
	theme.Primary = &config.ColorScheme{Light: `#000;</style><script>`, Dark: "#4a52ff"}

	page := RenderAuthPage(PageOptions{
		Title:       "Test",
		DisplayName: "Plat5",
		Theme:       theme,
		Body:        `<p>Hi</p>`,
	})
	if strings.Contains(strings.ToLower(page), "</style><script>") {
		t.Fatalf("rendered page allowed </style> breakout: %s", page)
	}

	rc := RenderContext{DisplayName: "Plat5", Theme: config.DefaultTheme("Plat5")}
	regVerify := RenderRegisterVerifyPage(rc, "a@b.com", "expired")
	if !strings.Contains(regVerify, `href="/register"`) || !strings.Contains(regVerify, `href="/login"`) {
		t.Fatalf("register verify missing restart/login links: %s", regVerify)
	}
	resetVerify := RenderResetVerifyPage(rc, "a@b.com", "expired")
	if !strings.Contains(resetVerify, `href="/reset"`) || !strings.Contains(resetVerify, `href="/login"`) {
		t.Fatalf("reset verify missing restart/login links: %s", resetVerify)
	}
	invLocked := RenderInviteFormPage(rc, "a@b.com", "a@b.com", "")
	if !strings.Contains(invLocked, `value="a@b.com" readonly />`) || !strings.Contains(invLocked, "Create account") {
		t.Fatalf("locked invite form missing readonly/button: %s", invLocked)
	}
	invUnlocked := RenderInviteFormPage(rc, "", "", "")
	if strings.Contains(invUnlocked, ` readonly />`) || !strings.Contains(invUnlocked, "6-digit verification code") {
		t.Fatalf("unlocked invite form unexpected output: %s", invUnlocked)
	}
	invVerify := RenderInviteVerifyPage(rc, "a@b.com", "")
	if !strings.Contains(invVerify, `name="step" value="verify"`) || !strings.Contains(invVerify, `name="email" value="a@b.com"`) {
		t.Fatalf("invite verify page missing hidden fields: %s", invVerify)
	}
	invUnavail := RenderInviteEmailVerificationUnavailablePage(rc)
	if !strings.Contains(invUnavail, "Unlocked invites require SMTP email verification to be configured; ask your administrator for an email-locked invite.") {
		t.Fatalf("invite email verification unavailable page unexpected output: %s", invUnavail)
	}
}
