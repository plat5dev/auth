package main

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"golang.org/x/term"

	"github.com/plat5dev/auth/config"
	"github.com/plat5dev/auth/crypto"
	"github.com/plat5dev/auth/db"
	"github.com/plat5dev/auth/keys"
	"github.com/plat5dev/auth/server"
	"github.com/plat5dev/auth/store"
	"github.com/plat5dev/auth/telemetry"
	"github.com/plat5dev/auth/ui"
)

var version = "dev"

func main() {
	if len(os.Args) < 2 {
		printUsage()
		os.Exit(2)
	}
	cmd := os.Args[1]
	args := os.Args[2:]

	var err error
	switch cmd {
	case "serve":
		err = runServe()
	case "migrate":
		err = runMigrate(args)
	case "healthcheck":
		err = runHealthcheck(args)
	case "keys":
		err = runKeys(args)
	case "user":
		err = runUser(args)
	case "user:set":
		err = runUserSet(args)
	case "user:list":
		err = runUserList()
	case "user:delete":
		err = runUserDelete(args)
	case "invite":
		err = runInvite(args)
	case "invite:create":
		err = runInviteCreate(args)
	case "invite:list":
		err = runInviteList()
	case "invite:revoke":
		err = runInviteRevoke(args)
	case "-h", "--help", "help":
		printUsage()
		return
	default:
		fmt.Fprintf(os.Stderr, "unknown command %q\n\n", cmd)
		printUsage()
		os.Exit(2)
	}
	if err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		os.Exit(1)
	}
}

func printUsage() {
	fmt.Fprintln(os.Stderr, `Plat5 Auth (OIDC 1.0 + OAuth 2.0 Issuer)

Usage:
  auth serve                                     Start the HTTP issuer and internal health/metrics server
  auth migrate [--strict]                        Run database migrations and grant APP_ROLE (default: auth_app)
  auth healthcheck [--live]                      Probe internal /health/ready (readiness, default) or /health/live (liveness)
  auth keys rotate [--revoke-previous]           Generate and activate a new ES256 signing key
  auth keys list                                 List signing keys and revocation/encryption status
  auth keys revoke <kid>                         Revoke an inactive signing key (removes from JWKS)
  auth user set <email> [password]               Create/update user password (or USER_PASSWORD env / TTY prompt)
  auth user list                                 List registered password users
  auth user delete <email>                       Remove a user's password login and revoke sessions
  auth invite create [--email <e>] [--ttl 7d]    Create a single-use signup invite link
  auth invite list                               List invites
  auth invite revoke <id>                        Revoke an invite by ID`)
}

func newHealthcheckClient() *http.Client {
	return &http.Client{
		Timeout: 2 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
}

// runHealthcheck probes the internal HTTP server on 127.0.0.1:<INTERNAL_PORT>.
// By default it checks readiness via /health/ready (verifies PostgreSQL connectivity
// and returns 503 while draining); pass --live to check liveness via /health/live
// (process-only liveness, independent of database availability or shutdown drain).
func runHealthcheck(args []string) error {
	return runHealthcheckWithClient(args, newHealthcheckClient())
}

func runHealthcheckWithClient(args []string, client *http.Client) error {
	path, err := parseHealthcheckPath(args)
	if err != nil {
		return err
	}
	internalPort, err := config.ParsePort("INTERNAL_PORT", os.Getenv("INTERNAL_PORT"), 5001)
	if err != nil {
		return err
	}
	target := fmt.Sprintf("http://127.0.0.1:%d%s", internalPort, path)
	resp, err := client.Get(target)
	if err != nil {
		return err
	}
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("healthcheck %s returned HTTP %d", target, resp.StatusCode)
	}
	return nil
}

func parseHealthcheckPath(args []string) (string, error) {
	path := "/health/ready"
	for _, a := range args {
		switch a {
		case "--live":
			path = "/health/live"
		default:
			return "", fmt.Errorf("unknown flag for healthcheck: %s", a)
		}
	}
	return path, nil
}

func runMigrate(args []string) error {
	var strict bool
	for _, a := range args {
		switch a {
		case "--strict":
			strict = true
		default:
			return fmt.Errorf("unknown flag for migrate: %s", a)
		}
	}
	logLevel, err := telemetry.ParseLogLevel(os.Getenv("LOG_LEVEL"))
	if err != nil {
		return err
	}
	logger := telemetry.NewLogger(os.Stdout, logLevel)

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGTERM, syscall.SIGINT)
	defer stop()

	dsn := strings.TrimSpace(os.Getenv("DATABASE_URL"))
	// B-1: No arbitrary 30s timeout on migrations so large DDL/index runs finish safely.
	pool, err := db.ConnectForMigration(ctx, dsn)
	if err != nil {
		return err
	}
	defer pool.Close()

	appRole := strings.TrimSpace(os.Getenv("APP_ROLE"))
	if appRole == "" {
		appRole = db.DefaultAppRole
	}
	if err := db.MigrateWithOptions(ctx, pool, appRole, db.MigrateOptions{
		Strict: strict,
		Logger: logger,
	}); err != nil {
		return err
	}
	logger.Info("auth migrations applied", "version", db.LatestVersion(), "app_role", appRole)
	return nil
}

func runServe() error {
	cfg, err := config.Load(os.Getenv)
	if err != nil {
		return err
	}
	if err := crypto.SetArgon2Concurrency(cfg.Argon2Concurrency); err != nil {
		return err
	}
	logger := telemetry.NewLogger(os.Stdout, cfg.LogLevel)

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGTERM, syscall.SIGINT)
	defer stop()

	otelProv, err := telemetry.Init(ctx, "auth", version)
	if err != nil {
		return fmt.Errorf("init telemetry: %w", err)
	}
	defer func() {
		shCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = otelProv.Shutdown(shCtx)
	}()

	pool, err := db.Connect(ctx, cfg.DatabaseURL)
	if err != nil {
		return err
	}
	defer pool.Close()
	otelProv.RegisterPoolMetrics(pool)

	if err := db.CheckAppRole(ctx, pool); err != nil {
		return err
	}

	st := store.NewPostgresStore(pool, store.WithMetrics(otelProv.Metrics))
	allowPlaintext := cfg.DevMode && cfg.KeyRing == nil
	ks := keys.NewPostgresSigningKeyStore(pool, cfg.KeyRing,
		keys.WithAllowPlaintext(allowPlaintext),
		keys.WithMetrics(otelProv.Metrics),
		keys.WithLogger(logger),
	)

	// Ensure an active ES256 signing key exists before accepting traffic.
	if _, err := ks.ActiveKey(ctx); err != nil {
		return fmt.Errorf("ensure active signing key: %w", err)
	}

	if cfg.DisableSignup {
		logger.Info("AUTH_DISABLE_SIGNUP=true: self-service registration is disabled (invite & CLI onboarding only)")
	}
	if cfg.DevMode {
		logger.Warn("AUTH_DEV_MODE=true: POST /dev/token is enabled and login codes are logged when SMTP is incomplete (never enable in production)")
		if allowPlaintext {
			logger.Warn("AUTH_KEY_ENCRYPTION_KEY is unset in AUTH_DEV_MODE: signing keys are stored unencrypted (never allow in production)")
		}
	}
	if len(cfg.DevUsers) > 0 {
		emails := make([]string, 0, len(cfg.DevUsers))
		for _, u := range cfg.DevUsers {
			hash, err := crypto.HashPasswordContext(ctx, u.Password)
			if err != nil {
				return fmt.Errorf("hash dev user %s: %w", u.Email, err)
			}
			if _, err := st.SetUserPasswordAtomic(ctx, u.Email, hash, true); err != nil {
				return fmt.Errorf("seed dev user %s: %w", u.Email, err)
			}
			emails = append(emails, u.Email)
		}
		logger.Warn("AUTH_DEV_USERS: seeded password logins", "emails", strings.Join(emails, ","))
	}

	// Tracked background expired-row purge (advisory-locked & chunked).
	bgCtx, bgCancel := context.WithCancel(ctx)
	var bgWg sync.WaitGroup
	bgWg.Add(1)
	go func() {
		defer bgWg.Done()
		runPurge := func() {
			pCtx, cancel := context.WithTimeout(bgCtx, 30*time.Second)
			defer cancel()
			removed, err := st.PurgeExpired(pCtx)
			if err != nil {
				if bgCtx.Err() != nil {
					return
				}
				otelProv.Metrics.RecordPurge("error")
				logger.Error("failed to purge expired auth rows", "err", err)
				return
			}
			otelProv.Metrics.RecordPurge("success")
			if removed > 0 {
				logger.Info("purged expired auth rows", "removed", removed)
			}
		}
		runPurge()
		ticker := time.NewTicker(time.Hour)
		defer ticker.Stop()
		for {
			select {
			case <-bgCtx.Done():
				return
			case <-ticker.C:
				runPurge()
			}
		}
	}()

	var draining atomic.Bool
	publicHandler := server.New(server.Deps{
		Config:   cfg,
		Store:    st,
		Keys:     ks,
		SendCode: ui.NewCodeSender(cfg.SMTP, cfg.DisplayName, cfg.DevMode, logger, otelProv.Metrics),
		StaticFS: publicFS(),
		Logger:   logger,
		Metrics:  otelProv.Metrics,
	})
	internalHandler := server.NewInternalHandler(
		func(rctx context.Context) error {
			var one int
			return pool.QueryRow(rctx, `SELECT 1`).Scan(&one)
		},
		&draining,
		otelProv.MetricsHandler,
	)

	pubSrv := &http.Server{
		Addr:              fmt.Sprintf(":%d", cfg.Port),
		Handler:           publicHandler,
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       30 * time.Second,
		WriteTimeout:      30 * time.Second,
		IdleTimeout:       60 * time.Second,
	}
	intSrv := &http.Server{
		Addr:              fmt.Sprintf(":%d", cfg.InternalPort),
		Handler:           internalHandler,
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       15 * time.Second,
		WriteTimeout:      15 * time.Second,
		IdleTimeout:       60 * time.Second,
	}

	errCh := make(chan error, 2)
	go func() {
		if err := pubSrv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
			errCh <- fmt.Errorf("public server: %w", err)
		}
	}()
	go func() {
		if err := intSrv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
			errCh <- fmt.Errorf("internal server: %w", err)
		}
	}()

	logger.Info("auth issuer listening", "port", cfg.Port, "internal_port", cfg.InternalPort, "version", version)

	var serveErr error
	select {
	case <-ctx.Done():
		logger.Info("shutting down auth issuer")
	case err := <-errCh:
		serveErr = err
		logger.Error("listener failed; shutting down auth issuer", "err", err)
	}

	// Flip /health/ready to 503 immediately, stop background purge, and drain both servers concurrently.
	draining.Store(true)
	bgCancel()

	shCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	var shWg sync.WaitGroup
	shWg.Add(2)
	go func() {
		defer shWg.Done()
		_ = pubSrv.Shutdown(shCtx)
	}()
	go func() {
		defer shWg.Done()
		_ = intSrv.Shutdown(shCtx)
	}()
	shWg.Wait()
	bgWg.Wait()
	return serveErr
}

func runKeys(args []string) error {
	if len(args) == 0 {
		printUsage()
		return errors.New("missing keys subcommand (rotate, list, revoke)")
	}
	switch args[0] {
	case "rotate":
		return runKeysRotate(args[1:])
	case "list":
		return runKeysList()
	case "revoke":
		return runKeysRevoke(args[1:])
	default:
		return fmt.Errorf("unknown keys subcommand %q", args[0])
	}
}

func newCLIKeyStore(ctx context.Context) (*keys.PostgresSigningKeyStore, func(), error) {
	devMode, err := config.ParseStrictBool("AUTH_DEV_MODE", os.Getenv("AUTH_DEV_MODE"))
	if err != nil {
		return nil, nil, err
	}
	keyRing, err := crypto.ParseKeyRing(os.Getenv("AUTH_KEY_ENCRYPTION_KEY"))
	if err != nil {
		return nil, nil, err
	}
	if !devMode && keyRing == nil {
		return nil, nil, errors.New("AUTH_KEY_ENCRYPTION_KEY must be set unless AUTH_DEV_MODE=true")
	}
	pool, err := db.Connect(ctx, os.Getenv("DATABASE_URL"))
	if err != nil {
		return nil, nil, err
	}
	ks := keys.NewPostgresSigningKeyStore(pool, keyRing, keys.WithAllowPlaintext(devMode && keyRing == nil))
	return ks, pool.Close, nil
}

func runKeysRotate(args []string) error {
	var revokePrev bool
	for _, a := range args {
		switch a {
		case "--revoke-previous":
			revokePrev = true
		default:
			return fmt.Errorf("unknown flag for keys rotate: %s", a)
		}
	}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	ks, closePool, err := newCLIKeyStore(ctx)
	if err != nil {
		return err
	}
	defer closePool()

	newKey, prevKid, err := ks.RotateKey(ctx, revokePrev)
	if err != nil {
		return err
	}
	fmt.Printf("Activated signing key %s (%s)\n", newKey.Kid, newKey.Alg)
	if prevKid != "" {
		if revokePrev {
			fmt.Printf("Revoked previous signing key %s (removed from JWKS)\n", prevKid)
		} else {
			fmt.Printf("Deactivated previous signing key %s (kept in JWKS for in-flight token verification)\n", prevKid)
		}
	}
	return nil
}

func runKeysList() error {
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	pool, err := db.Connect(ctx, os.Getenv("DATABASE_URL"))
	if err != nil {
		return err
	}
	defer pool.Close()

	list, err := keys.NewPostgresSigningKeyStore(pool, nil, keys.WithAllowPlaintext(true)).ListKeys(ctx)
	if err != nil {
		return err
	}
	if len(list) == 0 {
		fmt.Println("No signing keys yet.")
		return nil
	}
	for _, k := range list {
		state := "inactive"
		if k.Active {
			state = "active"
		}
		if k.RevokedAt != nil {
			state = fmt.Sprintf("revoked %s", k.RevokedAt.UTC().Format(time.RFC3339))
		}
		enc := "plaintext"
		if k.Encrypted {
			enc = "encrypted"
		}
		fmt.Printf("%s  %s  [%s]  (%s, created %s)\n", k.Kid, k.Alg, state, enc, k.CreatedAt.UTC().Format(time.RFC3339))
	}
	return nil
}

func runKeysRevoke(args []string) error {
	if len(args) < 1 {
		return errors.New("usage: auth keys revoke <kid>")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	pool, err := db.Connect(ctx, os.Getenv("DATABASE_URL"))
	if err != nil {
		return err
	}
	defer pool.Close()

	ok, err := keys.NewPostgresSigningKeyStore(pool, nil, keys.WithAllowPlaintext(true)).RevokeKey(ctx, args[0])
	if err != nil {
		return err
	}
	if !ok {
		return fmt.Errorf("signing key not found: %s", args[0])
	}
	fmt.Printf("Revoked signing key %s\n", args[0])
	return nil
}

func runUser(args []string) error {
	if len(args) == 0 {
		printUsage()
		return errors.New("missing user subcommand (set, list, delete)")
	}
	switch args[0] {
	case "set":
		return runUserSet(args[1:])
	case "list":
		return runUserList()
	case "delete":
		return runUserDelete(args[1:])
	default:
		return fmt.Errorf("unknown user subcommand %q", args[0])
	}
}

func readPasswordPrompt() (string, error) {
	fd := int(os.Stdin.Fd())
	if term.IsTerminal(fd) {
		fmt.Fprint(os.Stderr, "Password (min 8 chars): ")
		raw, err := term.ReadPassword(fd)
		fmt.Fprintln(os.Stderr)
		if err != nil {
			return "", fmt.Errorf("read password: %w", err)
		}
		return string(raw), nil
	}
	reader := bufio.NewReader(os.Stdin)
	line, err := reader.ReadString('\n')
	if err != nil && len(line) == 0 {
		return "", fmt.Errorf("read password: %w", err)
	}
	return strings.TrimRight(line, "\r\n"), nil
}

func runUserSet(args []string) error {
	if len(args) < 1 {
		return errors.New("usage: auth user set <email> [password]")
	}
	email := store.NormalizeEmail(args[0])
	if !store.IsValidEmail(email) {
		return fmt.Errorf("invalid email: %s", args[0])
	}
	var password string
	var err error
	if len(args) >= 2 {
		password = args[1]
	} else if envPw := os.Getenv("USER_PASSWORD"); envPw != "" {
		password = envPw
	} else {
		password, err = readPasswordPrompt()
		if err != nil {
			return err
		}
	}
	if len(password) < crypto.MinPasswordLength {
		return fmt.Errorf("password must be at least %d characters", crypto.MinPasswordLength)
	}
	if len(password) > crypto.MaxPasswordLength {
		return fmt.Errorf("password must be at most %d characters", crypto.MaxPasswordLength)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	pool, err := db.Connect(ctx, os.Getenv("DATABASE_URL"))
	if err != nil {
		return err
	}
	defer pool.Close()

	st := store.NewPostgresStore(pool)
	hash, err := crypto.HashPasswordContext(ctx, password)
	if err != nil {
		return err
	}
	user, err := st.SetUserPasswordAtomic(ctx, email, hash, true)
	if err != nil {
		return err
	}
	fmt.Printf("Set password for %s (user_id=%s)\n", email, user.ID)
	return nil
}

func runUserList() error {
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	pool, err := db.Connect(ctx, os.Getenv("DATABASE_URL"))
	if err != nil {
		return err
	}
	defer pool.Close()

	users, err := store.NewPostgresStore(pool).ListPasswordUsers(ctx)
	if err != nil {
		return err
	}
	if len(users) == 0 {
		fmt.Println("No users yet.")
		return nil
	}
	for _, u := range users {
		fmt.Printf("%s  %s  verified=%t  (%s)\n", u.UserID, u.Email, u.EmailVerified, u.CreatedAt.UTC().Format(time.RFC3339))
	}
	return nil
}

func runUserDelete(args []string) error {
	if len(args) < 1 {
		return errors.New("usage: auth user delete <email>")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	pool, err := db.Connect(ctx, os.Getenv("DATABASE_URL"))
	if err != nil {
		return err
	}
	defer pool.Close()

	email, found, err := store.NewPostgresStore(pool).DeleteUserAccount(ctx, args[0])
	if err != nil {
		return err
	}
	if !found {
		return fmt.Errorf("user not found: %s", email)
	}
	fmt.Printf("Removed password login for %s\n", email)
	return nil
}

func runInvite(args []string) error {
	if len(args) == 0 {
		printUsage()
		return errors.New("missing invite subcommand (create, list, revoke)")
	}
	switch args[0] {
	case "create":
		return runInviteCreate(args[1:])
	case "list":
		return runInviteList()
	case "revoke":
		return runInviteRevoke(args[1:])
	default:
		return fmt.Errorf("unknown invite subcommand %q", args[0])
	}
}

func unlockedInviteEnvWarning(email string, getenv func(string) string) (string, error) {
	if strings.TrimSpace(email) != "" {
		return "", nil
	}
	devMode, err := config.ParseStrictBool("AUTH_DEV_MODE", getenv("AUTH_DEV_MODE"))
	if err != nil {
		return "", err
	}
	if devMode {
		return "", nil
	}
	smtpCfg, err := config.ParseSMTPConfig(getenv)
	if err != nil {
		return "", err
	}
	if smtpCfg.Configured() {
		return "", nil
	}
	return "warning: unlocked invites require SMTP email verification (SMTP_HOST, SMTP_USER, SMTP_PASS, SMTP_FROM) or AUTH_DEV_MODE=true; auth serve will refuse redemption without SMTP. Pass --email <address> for an email-locked invite.", nil
}

func runInviteCreate(args []string) error {
	var email, ttlStr string
	for i := 0; i < len(args); i++ {
		switch args[i] {
		case "--email":
			if i+1 >= len(args) || strings.HasPrefix(args[i+1], "--") {
				return errors.New("missing value for --email")
			}
			i++
			email = args[i]
		case "--ttl":
			if i+1 >= len(args) || strings.HasPrefix(args[i+1], "--") {
				return errors.New("missing value for --ttl")
			}
			i++
			ttlStr = args[i]
		default:
			return fmt.Errorf("unknown flag or argument for invite create: %s", args[i])
		}
	}
	ttl, err := config.ParseTTL(ttlStr)
	if err != nil {
		return err
	}
	warn, err := unlockedInviteEnvWarning(email, os.Getenv)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	pool, err := db.Connect(ctx, os.Getenv("DATABASE_URL"))
	if err != nil {
		return err
	}
	defer pool.Close()

	created, err := store.NewPostgresStore(pool).CreateInvite(ctx, email, ttl)
	if err != nil {
		return err
	}
	pubURL, err := config.ParsePublicIssuerURL(os.Getenv("PUBLIC_ISSUER_URL"))
	if err != nil {
		return err
	}
	issuerBase := "http://localhost:5000"
	if pubURL != nil {
		issuerBase = config.FormatOrigin(pubURL)
	} else if p := strings.TrimSpace(os.Getenv("PORT")); p != "" {
		issuerBase = "http://localhost:" + p
	}
	fmt.Printf("Invite ID:  %s\n", created.ID)
	if created.Email != "" {
		fmt.Printf("Email:      %s\n", created.Email)
	}
	fmt.Printf("Expires:    %s\n", created.ExpiresAt.UTC().Format(time.RFC3339))
	fmt.Printf("Invite URL: %s/invite/%s\n", issuerBase, created.Token)
	if warn != "" {
		fmt.Fprintln(os.Stderr, warn)
	}
	return nil
}

func runInviteList() error {
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	pool, err := db.Connect(ctx, os.Getenv("DATABASE_URL"))
	if err != nil {
		return err
	}
	defer pool.Close()

	invites, err := store.NewPostgresStore(pool).ListInvites(ctx)
	if err != nil {
		return err
	}
	if len(invites) == 0 {
		fmt.Println("No invites.")
		return nil
	}
	now := time.Now()
	for _, inv := range invites {
		state := fmt.Sprintf("active until %s", inv.ExpiresAt.UTC().Format(time.RFC3339))
		if inv.UsedAt != nil {
			state = fmt.Sprintf("used %s", inv.UsedAt.UTC().Format(time.RFC3339))
		} else if !inv.ExpiresAt.After(now) {
			state = "expired"
		}
		em := inv.Email
		if em == "" {
			em = "(any email)"
		}
		fmt.Printf("%s  %s  [%s]\n", inv.ID, em, state)
	}
	return nil
}

func runInviteRevoke(args []string) error {
	if len(args) < 1 {
		return errors.New("usage: auth invite revoke <id>")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	pool, err := db.Connect(ctx, os.Getenv("DATABASE_URL"))
	if err != nil {
		return err
	}
	defer pool.Close()

	ok, err := store.NewPostgresStore(pool).RevokeInvite(ctx, args[0])
	if err != nil {
		return err
	}
	if !ok {
		return fmt.Errorf("invite not found: %s", args[0])
	}
	fmt.Printf("Revoked invite %s\n", args[0])
	return nil
}
