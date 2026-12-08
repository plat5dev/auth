package server

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/oklog/ulid/v2"

	"github.com/plat5dev/auth/config"
	"github.com/plat5dev/auth/crypto"
	"github.com/plat5dev/auth/store"
	"github.com/plat5dev/auth/ui"
)

// inviteTestStore is a minimal test-only store.Store implementation for exercising
// /invite/{token} HTTP handler flows without requiring a live Postgres instance.
type inviteTestStore struct {
	store.Store
	mu             sync.Mutex
	invites        map[string]*store.Invite // tokenHash -> Invite
	codes          []*store.VerificationCode
	passwords      map[string]string // email -> pwHash
	users          map[string]store.User
	lastConsumeCtx context.Context
}

func newInviteTestStore() *inviteTestStore {
	return &inviteTestStore{
		invites:   make(map[string]*store.Invite),
		passwords: make(map[string]string),
		users:     make(map[string]store.User),
	}
}

func (s *inviteTestStore) addInvite(email string, ttl time.Duration) (token string, inv *store.Invite) {
	s.mu.Lock()
	defer s.mu.Unlock()
	token = "invtok_" + ulid.Make().String()
	inv = &store.Invite{
		ID:        ulid.Make().String(),
		Email:     store.NormalizeEmail(email),
		ExpiresAt: time.Now().Add(ttl),
		CreatedAt: time.Now(),
	}
	s.invites[crypto.SHA256Hex(token)] = inv
	return token, inv
}

func (s *inviteTestStore) FindValidInvite(_ context.Context, token string) (*store.Invite, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	inv, ok := s.invites[crypto.SHA256Hex(token)]
	if !ok || inv.UsedAt != nil || !inv.ExpiresAt.After(time.Now()) {
		return nil, nil
	}
	cp := *inv
	return &cp, nil
}

func (s *inviteTestStore) GetPasswordHash(_ context.Context, email string) (string, bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	h, ok := s.passwords[store.NormalizeEmail(email)]
	return h, ok, nil
}

func (s *inviteTestStore) CreateVerificationCode(_ context.Context, v store.VerificationCode) (string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := time.Now()
	if v.Purpose == store.PurposeInvite && v.InviteID != "" {
		valid := false
		for _, inv := range s.invites {
			if inv.ID == v.InviteID && inv.UsedAt == nil && inv.ExpiresAt.After(now) {
				valid = true
				break
			}
		}
		if !valid {
			return "", store.ErrInviteInvalid
		}
	}
	for _, existing := range s.codes {
		if existing.UsedAt != nil || existing.Purpose != v.Purpose || existing.Email != v.Email {
			continue
		}
		if (v.Purpose == store.PurposeInvite && existing.InviteID == v.InviteID) ||
			(v.Purpose != store.PurposeInvite && existing.SessionID == v.SessionID) {
			existing.UsedAt = &now
			existing.PasswordHash = ""
		}
	}
	v.ID = ulid.Make().String()
	cp := v
	s.codes = append(s.codes, &cp)
	return v.ID, nil
}

func (s *inviteTestStore) ClaimVerificationAttempt(_ context.Context, purpose store.VerificationPurpose, email, bindingID string, maxAttempts int) (*store.VerificationCode, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := time.Now()
	for i := len(s.codes) - 1; i >= 0; i-- {
		c := s.codes[i]
		if c.Purpose != purpose || c.Email != email || c.UsedAt != nil || !c.ExpiresAt.After(now) {
			continue
		}
		if purpose == store.PurposeInvite && c.InviteID != bindingID {
			continue
		}
		if purpose != store.PurposeInvite && c.SessionID != bindingID {
			continue
		}
		if c.Attempts >= maxAttempts {
			return nil, nil
		}
		c.Attempts++
		cp := *c
		return &cp, nil
	}
	return nil, nil
}

func (s *inviteTestStore) ConsumeVerificationCode(ctx context.Context, id string) (bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.lastConsumeCtx = ctx
	if ctx != nil && ctx.Err() != nil {
		return false, ctx.Err()
	}
	now := time.Now()
	for _, c := range s.codes {
		if c.ID == id && c.UsedAt == nil && c.ExpiresAt.After(now) {
			c.UsedAt = &now
			c.PasswordHash = ""
			return true, nil
		}
	}
	return false, nil
}

func (s *inviteTestStore) RedeemInvite(ctx context.Context, token, email, passwordHash string) (store.RedeemStatus, *store.Invite, store.User, error) {
	return s.redeem(token, "", email, passwordHash)
}

func (s *inviteTestStore) RedeemInviteWithCode(ctx context.Context, token, codeID, email, passwordHash string) (store.RedeemStatus, *store.Invite, store.User, error) {
	return s.redeem(token, codeID, email, passwordHash)
}

func (s *inviteTestStore) redeem(token, codeID, email, passwordHash string) (store.RedeemStatus, *store.Invite, store.User, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := time.Now()
	inv, ok := s.invites[crypto.SHA256Hex(token)]
	if !ok || inv.UsedAt != nil || !inv.ExpiresAt.After(now) {
		return store.RedeemInvalid, nil, store.User{}, nil
	}
	targetEmail := store.NormalizeEmail(email)
	if inv.Email != "" {
		targetEmail = store.NormalizeEmail(inv.Email)
	} else {
		if codeID == "" {
			return store.RedeemCodeInvalid, nil, store.User{}, nil
		}
		var matched *store.VerificationCode
		for _, c := range s.codes {
			if c.ID == codeID && c.Purpose == store.PurposeInvite && c.InviteID == inv.ID && c.Email == targetEmail && c.UsedAt == nil && c.ExpiresAt.After(now) {
				matched = c
				break
			}
		}
		if matched == nil {
			return store.RedeemCodeInvalid, nil, store.User{}, nil
		}
		matched.UsedAt = &now
		matched.PasswordHash = ""
	}
	if _, exists := s.passwords[targetEmail]; exists {
		return store.RedeemConflict, nil, store.User{}, nil
	}
	s.passwords[targetEmail] = passwordHash
	inv.UsedAt = &now
	for _, c := range s.codes {
		if c.InviteID == inv.ID && c.UsedAt == nil {
			c.UsedAt = &now
			c.PasswordHash = ""
		}
	}
	u := store.User{ID: ulid.Make().String(), EmailVerified: true}
	s.users[targetEmail] = u
	cp := *inv
	return store.RedeemOK, &cp, u, nil
}

func newInviteUnitServer(st *inviteTestStore, cfgMod func(*config.Config), sendCode ui.CodeSender) *Server {
	pubURL, _ := config.ParsePublicIssuerURL("https://auth.example.com")
	tp, _ := config.ParseTrustedProxies("")
	cfg := &config.Config{
		DisplayName:     "Plat5",
		Theme:           config.DefaultTheme("Plat5"),
		PublicIssuerURL: pubURL,
		TrustedProxies:  tp,
		AllowedOrigins:  []string{"https://app.example.com"},
		TokenEmail:      true,
		DevMode:         true,
	}
	if cfgMod != nil {
		cfgMod(cfg)
	}
	return New(Deps{
		Config:        cfg,
		Store:         st,
		SendCode:      sendCode,
		Logger:        slog.New(slog.NewTextHandler(io.Discard, nil)),
		DisableLimits: true,
	})
}

func findCookie(rec *httptest.ResponseRecorder, name string) *http.Cookie {
	for _, c := range rec.Result().Cookies() {
		if c.Name == name {
			return c
		}
	}
	return nil
}

func TestInviteUnitUnlockedVerificationFlow(t *testing.T) {
	st := newInviteTestStore()
	token, inv := st.addInvite("", time.Hour)

	var sentEmail, sentCode string
	srv := newInviteUnitServer(st, nil, func(_ context.Context, email, code string) error {
		sentEmail = email
		sentCode = code
		return nil
	})

	// GET renders unlocked invite form mentioning verification code.
	rec := httptest.NewRecorder()
	srv.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "https://auth.example.com/invite/"+token, nil))
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "6-digit verification code") {
		t.Fatalf("GET unlocked invite: status=%d body=%s", rec.Code, rec.Body.String())
	}

	// Step 1 POST dispatches verification code, sets HttpOnly challenge cookie, and renders verify form without redeeming invite.
	form1 := url.Values{
		"email":    {"NewUser@Example.com"},
		"password": {"secure-pass-1"},
		"confirm":  {"secure-pass-1"},
	}.Encode()
	req := httptest.NewRequest(http.MethodPost, "https://auth.example.com/invite/"+token, strings.NewReader(form1))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	rec = httptest.NewRecorder()
	srv.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `name="step" value="verify"`) {
		t.Fatalf("POST step 1: status=%d body=%s", rec.Code, rec.Body.String())
	}
	if sentEmail != "newuser@example.com" || len(sentCode) != 6 {
		t.Fatalf("unexpected dispatched code: email=%q code=%q", sentEmail, sentCode)
	}
	if inv.UsedAt != nil {
		t.Fatal("invite must not be redeemed before verification code confirmation")
	}
	challengeCookie := findCookie(rec, inviteVerifyCookieHTTPS)
	if challengeCookie == nil || challengeCookie.Value == "" || !challengeCookie.HttpOnly || !challengeCookie.Secure || challengeCookie.SameSite != http.SameSiteLaxMode || challengeCookie.MaxAge != 600 || challengeCookie.Path != "/" {
		t.Fatalf("unexpected invite verify challenge cookie: %+v", challengeCookie)
	}

	// Step 2 with wrong code returns 400 and does not redeem.
	wrongCode := "000000"
	if sentCode == wrongCode {
		wrongCode = "999999"
	}
	req = httptest.NewRequest(http.MethodPost, "https://auth.example.com/invite/"+token, strings.NewReader(url.Values{
		"step":  {"verify"},
		"email": {"newuser@example.com"},
		"code":  {wrongCode},
	}.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.AddCookie(challengeCookie)
	rec = httptest.NewRecorder()
	srv.ServeHTTP(rec, req)
	if rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), "Invalid verification code.") {
		t.Fatalf("POST wrong code: status=%d body=%s", rec.Code, rec.Body.String())
	}

	// Step 2 with valid code + matching challenge cookie redeems atomically with email_verified = true and clears cookie.
	req = httptest.NewRequest(http.MethodPost, "https://auth.example.com/invite/"+token, strings.NewReader(url.Values{
		"step":  {"verify"},
		"email": {"newuser@example.com"},
		"code":  {sentCode},
	}.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.AddCookie(challengeCookie)
	rec = httptest.NewRecorder()
	srv.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "Account ready") {
		t.Fatalf("POST valid code: status=%d body=%s", rec.Code, rec.Body.String())
	}
	clearedCookie := findCookie(rec, inviteVerifyCookieHTTPS)
	if clearedCookie == nil || clearedCookie.MaxAge >= 0 || clearedCookie.Value != "" {
		t.Fatalf("expected challenge cookie to be cleared on redemption, got %+v", clearedCookie)
	}
	u, ok := st.users["newuser@example.com"]
	if !ok || !u.EmailVerified {
		t.Fatalf("expected verified user created, got ok=%v user=%+v", ok, u)
	}
	// Stored password hash verifies against chosen password.
	if !crypto.VerifyPassword("secure-pass-1", st.passwords["newuser@example.com"]) {
		t.Fatal("VerifyPassword returned false for chosen invite password")
	}

	// Reusing invite link returns 410 Gone.
	rec = httptest.NewRecorder()
	srv.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "https://auth.example.com/invite/"+token, nil))
	if rec.Code != http.StatusGone {
		t.Fatalf("expected 410 after redemption, got %d", rec.Code)
	}
}

func TestInviteUnitUnlockedRequiresSMTPInProd(t *testing.T) {
	st := newInviteTestStore()
	unlockedToken, _ := st.addInvite("", time.Hour)
	lockedToken, _ := st.addInvite("locked@example.com", time.Hour)

	codeCalled := false
	srv := newInviteUnitServer(st, func(cfg *config.Config) {
		cfg.DevMode = false
		cfg.SMTP = config.SMTPConfig{}
	}, func(_ context.Context, _, _ string) error {
		codeCalled = true
		return nil
	})

	wantMsg := "Unlocked invites require SMTP email verification to be configured; ask your administrator for an email-locked invite."
	for _, method := range []string{http.MethodGet, http.MethodPost} {
		var body io.Reader
		if method == http.MethodPost {
			body = strings.NewReader(url.Values{
				"email":    {"anyone@example.com"},
				"password": {"secure-pass-1"},
				"confirm":  {"secure-pass-1"},
			}.Encode())
		}
		req := httptest.NewRequest(method, "https://auth.example.com/invite/"+unlockedToken, body)
		if method == http.MethodPost {
			req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		}
		rec := httptest.NewRecorder()
		srv.ServeHTTP(rec, req)
		if rec.Code != http.StatusServiceUnavailable || !strings.Contains(rec.Body.String(), wantMsg) {
			t.Fatalf("%s unlocked without SMTP: status=%d body=%s", method, rec.Code, rec.Body.String())
		}
	}
	if codeCalled {
		t.Fatal("sendCode must not be called when unlocked invites are refused")
	}

	// Email-locked invite still succeeds without SMTP and creates verified user without sending code.
	req := httptest.NewRequest(http.MethodPost, "https://auth.example.com/invite/"+lockedToken, strings.NewReader(url.Values{
		"email":    {"locked@example.com"},
		"password": {"secure-pass-1"},
		"confirm":  {"secure-pass-1"},
	}.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	rec := httptest.NewRecorder()
	srv.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "Account ready") {
		t.Fatalf("locked invite in prod without SMTP: status=%d body=%s", rec.Code, rec.Body.String())
	}
	if codeCalled {
		t.Fatal("email-locked invite must not send a verification code")
	}
	if u := st.users["locked@example.com"]; !u.EmailVerified {
		t.Fatalf("locked invite user must have EmailVerified=true, got %+v", u)
	}

	// Unlocked invite DOES work in prod when SMTP is configured.
	var prodCode string
	srvSMTP := newInviteUnitServer(st, func(cfg *config.Config) {
		cfg.DevMode = false
		cfg.SMTP = config.SMTPConfig{
			Host: "smtp.example.com",
			Port: 587,
			User: "mailer",
			Pass: "secret",
			From: "auth@example.com",
		}
	}, func(_ context.Context, _, code string) error {
		prodCode = code
		return nil
	})
	req = httptest.NewRequest(http.MethodPost, "https://auth.example.com/invite/"+unlockedToken, strings.NewReader(url.Values{
		"email":    {"produser@example.com"},
		"password": {"secure-pass-1"},
		"confirm":  {"secure-pass-1"},
	}.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	rec = httptest.NewRecorder()
	srvSMTP.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK || prodCode == "" {
		t.Fatalf("unlocked invite with SMTP configured failed: status=%d code=%q body=%s", rec.Code, prodCode, rec.Body.String())
	}
}

func TestInviteUnitUnlockedDeliveryFailureAndMaxAttempts(t *testing.T) {
	st := newInviteTestStore()
	token, _ := st.addInvite("", time.Hour)

	// SMTP delivery failure consumes the created code using a detached cleanup context
	// even if the request context was cancelled, does not set the challenge cookie,
	// and surfaces ClientMessage.
	reqCtx, reqCancel := context.WithCancel(context.Background())
	srvFail := newInviteUnitServer(st, nil, func(_ context.Context, _, _ string) error {
		reqCancel()
		return &ui.ErrEmailDelivery{ClientMessage: "Could not send verification email.", Cause: errors.New("dial timeout")}
	})
	req := httptest.NewRequest(http.MethodPost, "https://auth.example.com/invite/"+token, strings.NewReader(url.Values{
		"email":    {"retry@example.com"},
		"password": {"secure-pass-1"},
		"confirm":  {"secure-pass-1"},
	}.Encode())).WithContext(reqCtx)
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	rec := httptest.NewRecorder()
	srvFail.ServeHTTP(rec, req)
	if rec.Code != http.StatusServiceUnavailable || !strings.Contains(rec.Body.String(), "Could not send verification email.") {
		t.Fatalf("delivery failure: status=%d body=%s", rec.Code, rec.Body.String())
	}
	if findCookie(rec, inviteVerifyCookieHTTPS) != nil {
		t.Fatal("failed delivery must not set invite challenge cookie")
	}
	if len(st.codes) != 1 || st.codes[0].UsedAt == nil {
		t.Fatalf("expected failed delivery code to be consumed/invalidated even when request ctx cancelled: %+v", st.codes)
	}
	if st.lastConsumeCtx == nil {
		t.Fatal("expected ConsumeVerificationCode to be called")
	}
	if _, hasDeadline := st.lastConsumeCtx.Deadline(); !hasDeadline {
		t.Fatal("expected ConsumeVerificationCode cleanup context to have a bounded deadline")
	}

	// Exhausting maxVerificationAttempts locks out further guesses on that code.
	var sentCode string
	srvOK := newInviteUnitServer(st, nil, func(_ context.Context, _, code string) error {
		sentCode = code
		return nil
	})
	req = httptest.NewRequest(http.MethodPost, "https://auth.example.com/invite/"+token, strings.NewReader(url.Values{
		"email":    {"retry@example.com"},
		"password": {"secure-pass-1"},
		"confirm":  {"secure-pass-1"},
	}.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	rec = httptest.NewRecorder()
	srvOK.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK || sentCode == "" {
		t.Fatalf("expected code dispatch, got %d", rec.Code)
	}
	challengeCookie := findCookie(rec, inviteVerifyCookieHTTPS)
	if challengeCookie == nil {
		t.Fatal("expected challenge cookie from step 1")
	}

	wrong := "000000"
	if sentCode == wrong {
		wrong = "111111"
	}
	for i := range maxVerificationAttempts {
		vReq := httptest.NewRequest(http.MethodPost, "https://auth.example.com/invite/"+token, strings.NewReader(url.Values{
			"step":  {"verify"},
			"email": {"retry@example.com"},
			"code":  {wrong},
		}.Encode()))
		vReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		vReq.AddCookie(challengeCookie)
		vRec := httptest.NewRecorder()
		srvOK.ServeHTTP(vRec, vReq)
		if vRec.Code != http.StatusBadRequest {
			t.Fatalf("attempt %d: got %d", i+1, vRec.Code)
		}
	}
	// Next attempt (even with the correct code and cookie) must fail as expired/too many attempts.
	vReq := httptest.NewRequest(http.MethodPost, "https://auth.example.com/invite/"+token, strings.NewReader(url.Values{
		"step":  {"verify"},
		"email": {"retry@example.com"},
		"code":  {sentCode},
	}.Encode()))
	vReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	vReq.AddCookie(challengeCookie)
	vRec := httptest.NewRecorder()
	srvOK.ServeHTTP(vRec, vReq)
	if vRec.Code != http.StatusBadRequest || !strings.Contains(vRec.Body.String(), "too many attempts") {
		t.Fatalf("expected lockout after max attempts, got %d body=%s", vRec.Code, vRec.Body.String())
	}
}

func TestInviteUnitChallengeCookiePreventsPasswordSubstitution(t *testing.T) {
	st := newInviteTestStore()
	token, inv := st.addInvite("", time.Hour)

	var lastCode string
	srv := newInviteUnitServer(st, nil, func(_ context.Context, _, code string) error {
		lastCode = code
		return nil
	})

	// 1. Victim starts step 1 in Browser A with their own password.
	req := httptest.NewRequest(http.MethodPost, "https://auth.example.com/invite/"+token, strings.NewReader(url.Values{
		"email":    {"victim@example.com"},
		"password": {"victim-pass-1"},
		"confirm":  {"victim-pass-1"},
	}.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	rec := httptest.NewRecorder()
	srv.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("victim step 1: status=%d body=%s", rec.Code, rec.Body.String())
	}
	victimCookie := findCookie(rec, inviteVerifyCookieHTTPS)
	victimCode := lastCode
	if victimCookie == nil || victimCode == "" {
		t.Fatalf("expected victim cookie and code, got cookie=%+v code=%q", victimCookie, victimCode)
	}

	// 2. Another browser WITHOUT the cookie cannot complete step 2 (and does not burn victim's attempts).
	noCookieReq := httptest.NewRequest(http.MethodPost, "https://auth.example.com/invite/"+token, strings.NewReader(url.Values{
		"step":  {"verify"},
		"email": {"victim@example.com"},
		"code":  {victimCode},
	}.Encode()))
	noCookieReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	rec = httptest.NewRecorder()
	srv.ServeHTTP(rec, noCookieReq)
	if rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), "expired or invalid") {
		t.Fatalf("missing cookie verify: status=%d body=%s", rec.Code, rec.Body.String())
	}
	if st.codes[0].Attempts != 0 {
		t.Fatalf("missing cookie attempt must not increment victim code attempts, got %d", st.codes[0].Attempts)
	}

	// 3. Another browser with a forged cookie cannot verify the victim's code.
	forgedReq := httptest.NewRequest(http.MethodPost, "https://auth.example.com/invite/"+token, strings.NewReader(url.Values{
		"step":  {"verify"},
		"email": {"victim@example.com"},
		"code":  {victimCode},
	}.Encode()))
	forgedReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	forgedReq.AddCookie(&http.Cookie{Name: inviteVerifyCookieHTTPS, Value: "forged-challenge-value"})
	rec = httptest.NewRecorder()
	srv.ServeHTTP(rec, forgedReq)
	if rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), "Invalid verification code.") {
		t.Fatalf("forged cookie verify: status=%d body=%s", rec.Code, rec.Body.String())
	}

	// 4. Attacker overwrites step 1 from Browser B for victim@example.com with attacker's password.
	attackerStep1 := httptest.NewRequest(http.MethodPost, "https://auth.example.com/invite/"+token, strings.NewReader(url.Values{
		"email":    {"victim@example.com"},
		"password": {"attacker-pass-9"},
		"confirm":  {"attacker-pass-9"},
	}.Encode()))
	attackerStep1.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	rec = httptest.NewRecorder()
	srv.ServeHTTP(rec, attackerStep1)
	if rec.Code != http.StatusOK {
		t.Fatalf("attacker step 1: status=%d body=%s", rec.Code, rec.Body.String())
	}
	attackerCode := lastCode

	// 5. Victim receives attackerCode in their inbox and submits it from Browser A (carrying victimCookie).
	// Because victimCookie != attackerCookie, verification MUST fail so attacker's password is NEVER installed.
	victimSubmit := httptest.NewRequest(http.MethodPost, "https://auth.example.com/invite/"+token, strings.NewReader(url.Values{
		"step":  {"verify"},
		"email": {"victim@example.com"},
		"code":  {attackerCode},
	}.Encode()))
	victimSubmit.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	victimSubmit.AddCookie(victimCookie)
	rec = httptest.NewRecorder()
	srv.ServeHTTP(rec, victimSubmit)
	if rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), "Invalid verification code.") {
		t.Fatalf("cross-browser substitution must fail: status=%d body=%s", rec.Code, rec.Body.String())
	}
	if _, created := st.passwords["victim@example.com"]; created || inv.UsedAt != nil {
		t.Fatalf("attacker password substitution must not create account or redeem invite: usedAt=%v", inv.UsedAt)
	}
}

func TestInviteUnitStep2RedeemConflict(t *testing.T) {
	st := newInviteTestStore()
	token, inv := st.addInvite("", time.Hour)

	var sentCode string
	srv := newInviteUnitServer(st, nil, func(_ context.Context, _, code string) error {
		sentCode = code
		return nil
	})

	// Step 1 succeeds for race@example.com.
	req := httptest.NewRequest(http.MethodPost, "https://auth.example.com/invite/"+token, strings.NewReader(url.Values{
		"email":    {"race@example.com"},
		"password": {"invite-pass-1"},
		"confirm":  {"invite-pass-1"},
	}.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	rec := httptest.NewRecorder()
	srv.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK || sentCode == "" {
		t.Fatalf("step 1: status=%d code=%q", rec.Code, sentCode)
	}
	cookie := findCookie(rec, inviteVerifyCookieHTTPS)
	if cookie == nil {
		t.Fatal("expected challenge cookie from step 1")
	}

	// Simulate race: another registration creates race@example.com before step 2 completes.
	existingHash, err := crypto.HashPassword("existing-owner-pass")
	if err != nil {
		t.Fatalf("HashPassword: %v", err)
	}
	st.mu.Lock()
	st.passwords["race@example.com"] = existingHash
	st.mu.Unlock()

	// Step 2 hits RedeemConflict -> 409 Conflict, invite stays unredeemed, existing password preserved.
	req = httptest.NewRequest(http.MethodPost, "https://auth.example.com/invite/"+token, strings.NewReader(url.Values{
		"step":  {"verify"},
		"email": {"race@example.com"},
		"code":  {sentCode},
	}.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.AddCookie(cookie)
	rec = httptest.NewRecorder()
	srv.ServeHTTP(rec, req)
	if rec.Code != http.StatusConflict || !strings.Contains(rec.Body.String(), "An account with this email already exists") {
		t.Fatalf("step 2 conflict: status=%d body=%s", rec.Code, rec.Body.String())
	}
	if inv.UsedAt != nil {
		t.Fatal("invite must not be marked used on RedeemConflict")
	}
	if !crypto.VerifyPassword("existing-owner-pass", st.passwords["race@example.com"]) {
		t.Fatal("existing password must not be overwritten on RedeemConflict")
	}
}

func TestInviteUnitRateLimitSeparationAndVerifyLimits(t *testing.T) {
	st := newInviteTestStore()
	token, _ := st.addInvite("", time.Hour)

	pubURL, _ := config.ParsePublicIssuerURL("https://auth.example.com")
	tp, _ := config.ParseTrustedProxies("")
	srv := New(Deps{
		Config: &config.Config{
			DisplayName:     "Plat5",
			Theme:           config.DefaultTheme("Plat5"),
			PublicIssuerURL: pubURL,
			TrustedProxies:  tp,
			AllowedOrigins:  []string{"https://app.example.com"},
			TokenEmail:      true,
			DevMode:         true,
		},
		Store: st,
		SendCode: func(_ context.Context, _, _ string) error {
			return nil
		},
		Logger:        slog.New(slog.NewTextHandler(io.Discard, nil)),
		DisableLimits: false,
	})

	// 1. Exhaust invite:ip bucket (20 requests/min) for IP1 via GET /invite/<token>.
	for i := range rateLimits["invite"].ip.limit {
		req := httptest.NewRequest(http.MethodGet, "https://auth.example.com/invite/"+token, nil)
		req.RemoteAddr = "198.51.100.10:1234"
		rec := httptest.NewRecorder()
		srv.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("GET %d: got %d, want 200", i+1, rec.Code)
		}
	}
	// 21st invite request from IP1 is rate-limited (429).
	blockedStep1 := httptest.NewRequest(http.MethodGet, "https://auth.example.com/invite/"+token, nil)
	blockedStep1.RemoteAddr = "198.51.100.10:1234"
	rec := httptest.NewRecorder()
	srv.ServeHTTP(rec, blockedStep1)
	if rec.Code != http.StatusTooManyRequests || rec.Header().Get("Retry-After") == "" {
		t.Fatalf("expected 429 + Retry-After on exhausted invite:ip, got %d hdr=%v", rec.Code, rec.Header())
	}

	// step=verify from the SAME IP1 uses the separate inviteVerify:ip bucket and is NOT blocked by invite:ip!
	verifyFromIP1 := httptest.NewRequest(http.MethodPost, "https://auth.example.com/invite/"+token, strings.NewReader(url.Values{
		"step":  {"verify"},
		"email": {"verify-bucket@example.com"},
		"code":  {"123456"},
	}.Encode()))
	verifyFromIP1.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	verifyFromIP1.RemoteAddr = "198.51.100.10:1234"
	rec = httptest.NewRecorder()
	srv.ServeHTTP(rec, verifyFromIP1)
	if rec.Code == http.StatusTooManyRequests {
		t.Fatalf("step=verify must not be charged against exhausted invite:ip bucket, got 429 body=%s", rec.Body.String())
	}
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 from inviteVerify on missing cookie, got %d", rec.Code)
	}

	// 2. Enforce inviteVerify:email limit (10 attempts/min) from a fresh IP2.
	for i := range rateLimits["inviteVerify"].email.limit {
		vReq := httptest.NewRequest(http.MethodPost, "https://auth.example.com/invite/"+token, strings.NewReader(url.Values{
			"step":  {"verify"},
			"email": {"email-limit@example.com"},
			"code":  {"123456"},
		}.Encode()))
		vReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		vReq.RemoteAddr = "198.51.100.20:1234"
		vRec := httptest.NewRecorder()
		srv.ServeHTTP(vRec, vReq)
		if vRec.Code != http.StatusBadRequest {
			t.Fatalf("inviteVerify email attempt %d: got %d, want 400", i+1, vRec.Code)
		}
	}
	overEmailReq := httptest.NewRequest(http.MethodPost, "https://auth.example.com/invite/"+token, strings.NewReader(url.Values{
		"step":  {"verify"},
		"email": {"email-limit@example.com"},
		"code":  {"123456"},
	}.Encode()))
	overEmailReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	overEmailReq.RemoteAddr = "198.51.100.21:1234"
	rec = httptest.NewRecorder()
	srv.ServeHTTP(rec, overEmailReq)
	if rec.Code != http.StatusTooManyRequests || rec.Header().Get("Retry-After") == "" {
		t.Fatalf("expected 429 on inviteVerify:email limit, got %d body=%s", rec.Code, rec.Body.String())
	}

	// 3. Enforce inviteVerify:ip limit (20 attempts/min) across distinct emails on IP3,
	// while keeping invite:ip on IP3 uncharged.
	for i := range rateLimits["inviteVerify"].ip.limit {
		vReq := httptest.NewRequest(http.MethodPost, "https://auth.example.com/invite/"+token, strings.NewReader(url.Values{
			"step":  {"verify"},
			"email": {"user-" + ulid.Make().String() + "@example.com"},
			"code":  {"123456"},
		}.Encode()))
		vReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		vReq.RemoteAddr = "198.51.100.30:1234"
		vRec := httptest.NewRecorder()
		srv.ServeHTTP(vRec, vReq)
		if vRec.Code != http.StatusBadRequest {
			t.Fatalf("inviteVerify ip attempt %d: got %d, want 400", i+1, vRec.Code)
		}
	}
	overIPReq := httptest.NewRequest(http.MethodPost, "https://auth.example.com/invite/"+token, strings.NewReader(url.Values{
		"step":  {"verify"},
		"email": {"fresh-email@example.com"},
		"code":  {"123456"},
	}.Encode()))
	overIPReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	overIPReq.RemoteAddr = "198.51.100.30:1234"
	rec = httptest.NewRecorder()
	srv.ServeHTTP(rec, overIPReq)
	if rec.Code != http.StatusTooManyRequests || rec.Header().Get("Retry-After") == "" {
		t.Fatalf("expected 429 on inviteVerify:ip limit, got %d body=%s", rec.Code, rec.Body.String())
	}
	// GET /invite/<token> from IP3 still succeeds because inviteVerify:ip did not consume invite:ip.
	getIP3 := httptest.NewRequest(http.MethodGet, "https://auth.example.com/invite/"+token, nil)
	getIP3.RemoteAddr = "198.51.100.30:1234"
	rec = httptest.NewRecorder()
	srv.ServeHTTP(rec, getIP3)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected GET from IP3 to succeed after inviteVerify:ip exhaustion, got %d", rec.Code)
	}
}

type inviteGoneOnCreateStore struct {
	*inviteTestStore
}

func (s *inviteGoneOnCreateStore) CreateVerificationCode(ctx context.Context, v store.VerificationCode) (string, error) {
	// Simulate concurrent redemption/revocation between FindValidInvite and CreateVerificationCode.
	now := time.Now()
	s.mu.Lock()
	for _, inv := range s.invites {
		if inv.ID == v.InviteID {
			inv.UsedAt = &now
		}
	}
	s.mu.Unlock()
	return s.inviteTestStore.CreateVerificationCode(ctx, v)
}

func TestInviteUnitStep1ConcurrentInviteGoneReturns410(t *testing.T) {
	base := newInviteTestStore()
	token, _ := base.addInvite("", time.Hour)

	pubURL, _ := config.ParsePublicIssuerURL("https://auth.example.com")
	tp, _ := config.ParseTrustedProxies("")
	codeSent := false
	srv := New(Deps{
		Config: &config.Config{
			DisplayName:     "Plat5",
			Theme:           config.DefaultTheme("Plat5"),
			PublicIssuerURL: pubURL,
			TrustedProxies:  tp,
			TokenEmail:      true,
			DevMode:         true,
		},
		Store: &inviteGoneOnCreateStore{inviteTestStore: base},
		SendCode: func(_ context.Context, _, _ string) error {
			codeSent = true
			return nil
		},
		Logger:        slog.New(slog.NewTextHandler(io.Discard, nil)),
		DisableLimits: true,
	})

	req := httptest.NewRequest(http.MethodPost, "https://auth.example.com/invite/"+token, strings.NewReader(url.Values{
		"email":    {"late@example.com"},
		"password": {"secure-pass-1"},
		"confirm":  {"secure-pass-1"},
	}.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	rec := httptest.NewRecorder()
	srv.ServeHTTP(rec, req)
	if rec.Code != http.StatusGone {
		t.Fatalf("expected 410 Gone when invite invalidated before CreateVerificationCode, got %d body=%s", rec.Code, rec.Body.String())
	}
	if codeSent {
		t.Fatal("sendCode must not be called when CreateVerificationCode returns ErrInviteInvalid")
	}
	if findCookie(rec, inviteVerifyCookieHTTPS) != nil {
		t.Fatal("challenge cookie must not be set when CreateVerificationCode fails")
	}
}
