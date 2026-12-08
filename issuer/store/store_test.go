package store

import (
	"context"
	"errors"
	"fmt"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/oklog/ulid/v2"

	"github.com/plat5dev/auth/crypto"
	"github.com/plat5dev/auth/db"
)

var (
	testPool   *pgxpool.Pool
	testSchema string
)

func TestMain(m *testing.M) {
	dsn := db.EnvTestDatabaseURL()
	if dsn == "" {
		if strings.EqualFold(strings.TrimSpace(os.Getenv("CI")), "true") {
			fmt.Fprintln(os.Stderr, "AUTH_TEST_DATABASE_URL or TEST_DATABASE_URL must be set when CI=true")
			os.Exit(1)
		}
		os.Exit(m.Run())
	}
	ctx := context.Background()
	testSchema = "test_auth_store_" + strings.ToLower(ulid.Make().String()[:10])
	var err error
	testPool, err = db.ConnectSchema(ctx, dsn, testSchema)
	if err != nil {
		fmt.Fprintf(os.Stderr, "connect test db: %v\n", err)
		os.Exit(1)
	}
	if err := db.MigrateSchema(ctx, testPool, testSchema); err != nil {
		fmt.Fprintf(os.Stderr, "migrate test db: %v\n", err)
		testPool.Close()
		os.Exit(1)
	}
	code := m.Run()
	_, _ = testPool.Exec(context.Background(), fmt.Sprintf("DROP SCHEMA IF EXISTS %s CASCADE", testSchema))
	testPool.Close()
	os.Exit(code)
}

func testPostgresStore(t *testing.T) *PostgresStore {
	t.Helper()
	if testPool == nil {
		t.Skip("AUTH_TEST_DATABASE_URL / TEST_DATABASE_URL not set")
	}
	if err := db.TruncateSchema(context.Background(), testPool, testSchema); err != nil {
		t.Fatalf("TruncateSchema: %v", err)
	}
	return NewPostgresStore(testPool)
}

func TestPostgresUsersRegistrationResetAndDeletion(t *testing.T) {
	s := testPostgresStore(t)
	ctx := context.Background()

	hash1, err := crypto.HashPassword("password123")
	if err != nil {
		t.Fatalf("HashPassword: %v", err)
	}
	hash2, err := crypto.HashPassword("password456")
	if err != nil {
		t.Fatalf("HashPassword: %v", err)
	}

	// Session + verification code + atomic registration.
	sessID := ulid.Make().String()
	if err := s.CreateSession(ctx, AuthSession{
		ID:                  sessID,
		ClientID:            "plat5",
		RedirectURI:         "https://app.example.com/cb",
		Scope:               "openid email",
		CodeChallenge:       "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM",
		CodeChallengeMethod: "S256",
		ExpiresAt:           time.Now().Add(10 * time.Minute),
	}); err != nil {
		t.Fatalf("CreateSession: %v", err)
	}
	gotSess, err := s.GetSession(ctx, sessID)
	if err != nil || gotSess == nil || gotSess.ClientID != "plat5" {
		t.Fatalf("GetSession: %+v err=%v", gotSess, err)
	}

	codeID, err := s.CreateVerificationCode(ctx, VerificationCode{
		Purpose:      PurposeRegister,
		Email:        "alice@example.com",
		SessionID:    sessID,
		CodeHash:     crypto.SHA256Hex("123456"),
		PasswordHash: hash1,
		ExpiresAt:    time.Now().Add(10 * time.Minute),
	})
	if err != nil || codeID == "" {
		t.Fatalf("CreateVerificationCode: %q err=%v", codeID, err)
	}
	claimed, err := s.ClaimVerificationAttempt(ctx, PurposeRegister, "alice@example.com", sessID, 2)
	if err != nil || claimed == nil || claimed.ID != codeID || claimed.Attempts != 1 {
		t.Fatalf("ClaimVerificationAttempt: %+v err=%v", claimed, err)
	}
	regStatus, u, err := s.CompleteRegistrationAtomic(ctx, codeID, "alice@example.com", hash1)
	if err != nil || regStatus != RegisterOK || u.ID == "" || !u.EmailVerified {
		t.Fatalf("CompleteRegistrationAtomic: status=%v user=%+v err=%v", regStatus, u, err)
	}
	// Re-consuming the same code returns RegisterCodeInvalid.
	regStatus2, _, err := s.CompleteRegistrationAtomic(ctx, codeID, "alice@example.com", hash1)
	if err != nil || regStatus2 != RegisterCodeInvalid {
		t.Fatalf("expected RegisterCodeInvalid on replay, got %v err=%v", regStatus2, err)
	}

	// Create refresh token, then verify CompletePasswordResetAtomic revokes it atomically.
	famID := ulid.Make().String()
	rtHash := crypto.SHA256Hex("rt-before-reset")
	if err := s.CreateRefreshToken(ctx, RefreshToken{
		TokenHash: rtHash,
		FamilyID:  famID,
		UserID:    u.ID,
		Email:     "alice@example.com",
		ClientID:  "plat5",
		Scope:     "openid email",
		ExpiresAt: time.Now().Add(time.Hour),
	}); err != nil {
		t.Fatalf("CreateRefreshToken: %v", err)
	}

	resetCodeID, err := s.CreateVerificationCode(ctx, VerificationCode{
		Purpose:   PurposeReset,
		Email:     "alice@example.com",
		SessionID: sessID,
		CodeHash:  crypto.SHA256Hex("654321"),
		ExpiresAt: time.Now().Add(10 * time.Minute),
	})
	if err != nil {
		t.Fatalf("CreateVerificationCode reset: %v", err)
	}
	resetOK, err := s.CompletePasswordResetAtomic(ctx, resetCodeID, "alice@example.com", hash2)
	if err != nil || !resetOK {
		t.Fatalf("CompletePasswordResetAtomic: ok=%v err=%v", resetOK, err)
	}
	gotHash, found, err := s.GetPasswordHash(ctx, "alice@example.com")
	if err != nil || !found || gotHash != hash2 {
		t.Fatalf("GetPasswordHash after reset: found=%v err=%v", found, err)
	}
	rotAfterReset, err := s.RotateRefreshToken(ctx, RotateInput{
		TokenHash:     rtHash,
		NextTokenHash: crypto.SHA256Hex("rt-after"),
		NextExpiresAt: time.Now().Add(time.Hour),
		ClientID:      "plat5",
	})
	if err != nil || rotAfterReset.Status != RotateReused {
		t.Fatalf("expected revoked token after reset, got %+v err=%v", rotAfterReset, err)
	}

	// SetUserPasswordAtomic + ListPasswordUsers + ConsumeSession.
	bob, err := s.SetUserPasswordAtomic(ctx, "bob@example.com", hash1, true)
	if err != nil || bob.ID == "" {
		t.Fatalf("SetUserPasswordAtomic: %+v err=%v", bob, err)
	}
	users, err := s.ListPasswordUsers(ctx)
	if err != nil || len(users) != 2 {
		t.Fatalf("ListPasswordUsers: %+v err=%v", users, err)
	}
	if ok, err := s.ConsumeSession(ctx, sessID); err != nil || !ok {
		t.Fatalf("ConsumeSession: ok=%v err=%v", ok, err)
	}

	// DeleteUserAccount reports not-found for unknown email and removes existing + orphan users row.
	if _, existed, err := s.DeleteUserAccount(ctx, "nobody@example.com"); err != nil || existed {
		t.Fatalf("expected not-found for nobody, got existed=%v err=%v", existed, err)
	}
	if _, existed, err := s.DeleteUserAccount(ctx, "bob@example.com"); err != nil || !existed {
		t.Fatalf("DeleteUserAccount bob: existed=%v err=%v", existed, err)
	}
	var bobUserCount int
	if err := testPool.QueryRow(ctx, `SELECT COUNT(*) FROM users WHERE id = $1`, bob.ID).Scan(&bobUserCount); err != nil {
		t.Fatalf("check orphan user cleanup: %v", err)
	}
	if bobUserCount != 0 {
		t.Fatalf("expected orphan users row deleted for bob, count=%d", bobUserCount)
	}
}

func TestPostgresInvitesEmailVerifiedAndAuthCodeAndPurge(t *testing.T) {
	s := testPostgresStore(t)
	ctx := context.Background()
	hash, err := crypto.HashPassword("password123")
	if err != nil {
		t.Fatalf("HashPassword: %v", err)
	}

	// Locked invite -> email_verified = true; unlocked invite requires a verified PurposeInvite code -> email_verified = true.
	lockedInv, err := s.CreateInvite(ctx, "locked@example.com", time.Hour)
	if err != nil {
		t.Fatalf("CreateInvite locked: %v", err)
	}
	unlockedInv, err := s.CreateInvite(ctx, "", time.Hour)
	if err != nil {
		t.Fatalf("CreateInvite unlocked: %v", err)
	}
	if foundInv, err := s.FindValidInvite(ctx, lockedInv.Token); err != nil || foundInv == nil || foundInv.Email != "locked@example.com" {
		t.Fatalf("FindValidInvite: %+v err=%v", foundInv, err)
	}
	stLocked, _, uLocked, err := s.RedeemInvite(ctx, lockedInv.Token, "ignored@example.com", hash)
	if err != nil || stLocked != RedeemOK || !uLocked.EmailVerified {
		t.Fatalf("locked invite redeem: status=%v user=%+v err=%v", stLocked, uLocked, err)
	}
	// Unlocked invite without a verification code must be refused without consuming the invite.
	stUnverified, _, _, err := s.RedeemInvite(ctx, unlockedInv.Token, "open@example.com", hash)
	if err != nil || stUnverified != RedeemCodeInvalid {
		t.Fatalf("unlocked invite without code must return RedeemCodeInvalid: status=%v err=%v", stUnverified, err)
	}
	// Create + claim PurposeInvite verification code, then redeem atomically -> email_verified = true.
	invCodeID, err := s.CreateVerificationCode(ctx, VerificationCode{
		Purpose:      PurposeInvite,
		Email:        "open@example.com",
		InviteID:     unlockedInv.ID,
		CodeHash:     crypto.SHA256Hex("246810"),
		PasswordHash: hash,
		ExpiresAt:    time.Now().Add(10 * time.Minute),
	})
	if err != nil || invCodeID == "" {
		t.Fatalf("CreateVerificationCode invite: %q err=%v", invCodeID, err)
	}
	claimedInv, err := s.ClaimVerificationAttempt(ctx, PurposeInvite, "open@example.com", unlockedInv.ID, 5)
	if err != nil || claimedInv == nil || claimedInv.ID != invCodeID || claimedInv.InviteID != unlockedInv.ID || claimedInv.Attempts != 1 {
		t.Fatalf("ClaimVerificationAttempt invite: %+v err=%v", claimedInv, err)
	}
	// Wrong email cannot use another email's verification code.
	stWrongEmail, _, _, err := s.RedeemInviteWithCode(ctx, unlockedInv.Token, invCodeID, "other@example.com", hash)
	if err != nil || stWrongEmail != RedeemCodeInvalid {
		t.Fatalf("mismatched email must return RedeemCodeInvalid: status=%v err=%v", stWrongEmail, err)
	}
	stUnlocked, _, uUnlocked, err := s.RedeemInviteWithCode(ctx, unlockedInv.Token, invCodeID, "open@example.com", hash)
	if err != nil || stUnlocked != RedeemOK || !uUnlocked.EmailVerified {
		t.Fatalf("unlocked invite with verified code must set email_verified=true: status=%v user=%+v err=%v", stUnlocked, uUnlocked, err)
	}
	// Invite is now consumed.
	if foundAfter, err := s.FindValidInvite(ctx, unlockedInv.Token); err != nil || foundAfter != nil {
		t.Fatalf("expected redeemed unlocked invite to be unavailable, got %+v err=%v", foundAfter, err)
	}
	// Creating a new verification code for an already-redeemed invite returns ErrInviteInvalid.
	if _, err := s.CreateVerificationCode(ctx, VerificationCode{
		Purpose:      PurposeInvite,
		Email:        "late@example.com",
		InviteID:     unlockedInv.ID,
		CodeHash:     crypto.SHA256Hex("111111"),
		PasswordHash: hash,
		ExpiresAt:    time.Now().Add(10 * time.Minute),
	}); !errors.Is(err, ErrInviteInvalid) {
		t.Fatalf("expected ErrInviteInvalid for consumed invite, got %v", err)
	}

	// AuthCode ConsumeAuthCode joins live users.email_verified (both true and false).
	verifiedCodeHash := crypto.SHA256Hex("auth-code-open")
	if err := s.CreateAuthCode(ctx, AuthCode{
		CodeHash:            verifiedCodeHash,
		UserID:              uUnlocked.ID,
		Email:               "open@example.com",
		ClientID:            "plat5",
		RedirectURI:         "https://app.example.com/cb",
		Scope:               "openid email",
		CodeChallenge:       "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM",
		CodeChallengeMethod: "S256",
		ExpiresAt:           time.Now().Add(time.Minute),
	}); err != nil {
		t.Fatalf("CreateAuthCode verified: %v", err)
	}
	consumedVerified, err := s.ConsumeAuthCode(ctx, verifiedCodeHash)
	if err != nil || consumedVerified == nil || !consumedVerified.EmailVerified {
		t.Fatalf("expected EmailVerified=true on consumed auth code for verified invite user, got %+v err=%v", consumedVerified, err)
	}

	uUnverified, err := s.SetUserPasswordAtomic(ctx, "unverified@example.com", hash, false)
	if err != nil || uUnverified.EmailVerified {
		t.Fatalf("SetUserPasswordAtomic unverified: %+v err=%v", uUnverified, err)
	}
	unverifiedCodeHash := crypto.SHA256Hex("auth-code-unverified")
	if err := s.CreateAuthCode(ctx, AuthCode{
		CodeHash:            unverifiedCodeHash,
		UserID:              uUnverified.ID,
		Email:               "unverified@example.com",
		ClientID:            "plat5",
		RedirectURI:         "https://app.example.com/cb",
		Scope:               "openid email",
		CodeChallenge:       "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM",
		CodeChallengeMethod: "S256",
		ExpiresAt:           time.Now().Add(time.Minute),
	}); err != nil {
		t.Fatalf("CreateAuthCode unverified: %v", err)
	}
	consumedUnverified, err := s.ConsumeAuthCode(ctx, unverifiedCodeHash)
	if err != nil || consumedUnverified == nil || consumedUnverified.EmailVerified {
		t.Fatalf("expected EmailVerified=false on consumed auth code for unverified user, got %+v err=%v", consumedUnverified, err)
	}

	// Invite list & revoke.
	extraInv, err := s.CreateInvite(ctx, "extra@example.com", time.Hour)
	if err != nil {
		t.Fatalf("CreateInvite extra: %v", err)
	}
	invs, err := s.ListInvites(ctx)
	if err != nil || len(invs) != 3 {
		t.Fatalf("ListInvites: %+v err=%v", invs, err)
	}
	if ok, err := s.RevokeInvite(ctx, extraInv.ID); err != nil || !ok {
		t.Fatalf("RevokeInvite: ok=%v err=%v", ok, err)
	}

	// Expired session purged by PurgeExpired; concurrent advisory lock causes second caller to skip cleanly.
	if err := s.CreateSession(ctx, AuthSession{
		ID:                  ulid.Make().String(),
		ClientID:            "plat5",
		RedirectURI:         "https://app.example.com/cb",
		CodeChallenge:       "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM",
		CodeChallengeMethod: "S256",
		ExpiresAt:           time.Now().Add(-time.Hour),
	}); err != nil {
		t.Fatalf("CreateSession expired: %v", err)
	}

	lockConn, err := testPool.Acquire(ctx)
	if err != nil {
		t.Fatalf("acquire lockConn: %v", err)
	}
	var gotLock bool
	if err := lockConn.QueryRow(ctx, `SELECT pg_try_advisory_lock($1, $2)`, purgeLockNamespace, purgeLockKey).Scan(&gotLock); err != nil || !gotLock {
		lockConn.Release()
		t.Fatalf("hold purge lock: gotLock=%v err=%v", gotLock, err)
	}
	skipped, err := s.PurgeExpired(ctx)
	if err != nil || skipped != 0 {
		lockConn.Release()
		t.Fatalf("expected PurgeExpired to skip when advisory lock held, got %d err=%v", skipped, err)
	}
	_, _ = lockConn.Exec(ctx, `SELECT pg_advisory_unlock($1, $2)`, purgeLockNamespace, purgeLockKey)
	lockConn.Release()

	purged, err := s.PurgeExpired(ctx)
	if err != nil || purged < 1 {
		t.Fatalf("expected PurgeExpired to delete expired session, got %d err=%v", purged, err)
	}
}

func TestPostgresRefreshRotationAndReplayRevocation(t *testing.T) {
	s := testPostgresStore(t)
	ctx := context.Background()

	hash, err := crypto.HashPassword("password123")
	if err != nil {
		t.Fatalf("HashPassword: %v", err)
	}
	user, err := s.SetUserPasswordAtomic(ctx, "alice@example.com", hash, true)
	if err != nil {
		t.Fatalf("SetUserPasswordAtomic: %v", err)
	}

	famID := ulid.Make().String()
	t1 := crypto.SHA256Hex("rt-1")
	t2 := crypto.SHA256Hex("rt-2")
	t3 := crypto.SHA256Hex("rt-3")

	if err := s.CreateRefreshToken(ctx, RefreshToken{
		TokenHash: t1,
		FamilyID:  famID,
		UserID:    user.ID,
		Email:     "alice@example.com",
		ClientID:  "plat5",
		Scope:     "openid email",
		ExpiresAt: time.Now().Add(time.Hour),
	}); err != nil {
		t.Fatalf("CreateRefreshToken: %v", err)
	}

	res1, err := s.RotateRefreshToken(ctx, RotateInput{
		TokenHash:     t1,
		NextTokenHash: t2,
		NextExpiresAt: time.Now().Add(time.Hour),
		ClientID:      "plat5",
	})
	if err != nil || res1.Status != RotateOK || res1.Record.Scope != "openid email" || !res1.Record.EmailVerified {
		t.Fatalf("first rotation failed: %+v, err=%v", res1, err)
	}

	// Replay of t1 must revoke the entire family (including t2).
	replay, err := s.RotateRefreshToken(ctx, RotateInput{
		TokenHash:     t1,
		NextTokenHash: t3,
		NextExpiresAt: time.Now().Add(time.Hour),
		ClientID:      "plat5",
	})
	if err != nil || replay.Status != RotateReused {
		t.Fatalf("expected RotateReused on replay, got %+v, err=%v", replay, err)
	}

	// Now t2 must also be rejected as reused/revoked.
	afterReplay, err := s.RotateRefreshToken(ctx, RotateInput{
		TokenHash:     t2,
		NextTokenHash: crypto.SHA256Hex("rt-4"),
		NextExpiresAt: time.Now().Add(time.Hour),
		ClientID:      "plat5",
	})
	if err != nil || afterReplay.Status != RotateReused {
		t.Fatalf("expected descendant t2 to be revoked after replay, got %+v, err=%v", afterReplay, err)
	}
}
