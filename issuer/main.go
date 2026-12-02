package main

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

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
		err = runMigrate()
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
  auth migrate                                   Run database migrations and grant APP_ROLE (default: auth_app)
  auth user set <email> [password]               Create/update user password (or USER_PASSWORD env / stdin)
  auth user list                                 List registered password users
  auth user delete <email>                       Remove a user's password login and revoke sessions
  auth invite create [--email <e>] [--ttl 7d]    Create a single-use signup invite link
  auth invite list                               List invites
  auth invite revoke <id>                        Revoke an invite by ID`)
}

func newLogger() *slog.Logger {
	return slog.New(slog.NewJSONHandler(os.Stdout, &slog.HandlerOptions{Level: slog.LevelInfo}))
}

func runMigrate() error {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	dsn := strings.TrimSpace(os.Getenv("DATABASE_URL"))
	pool, err := db.Connect(ctx, dsn)
	if err != nil {
		return err
	}
	defer pool.Close()

	appRole := strings.TrimSpace(os.Getenv("APP_ROLE"))
	if appRole == "" {
		appRole = db.DefaultAppRole
	}
	if err := db.Migrate(ctx, pool, appRole); err != nil {
		return err
	}
	newLogger().Info("auth migrations applied", "version", db.LatestVersion(), "app_role", appRole)
	return nil
}

func runServe() error {
	logger := newLogger()
	cfg, err := config.Load(os.Getenv)
	if err != nil {
		return err
	}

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

	if err := db.CheckAppRole(ctx, pool); err != nil {
		return err
	}

	st := store.NewPostgresStore(pool)
	ks := keys.NewPostgresSigningKeyStore(pool)

	// Ensure an active ES256 signing key exists before accepting traffic.
	if _, err := ks.ActiveKey(ctx); err != nil {
		return fmt.Errorf("ensure active signing key: %w", err)
	}

	if cfg.DisableSignup {
		logger.Info("AUTH_DISABLE_SIGNUP=true: self-service registration is disabled (invite & CLI onboarding only)")
	}
	if cfg.DevMode {
		logger.Warn("AUTH_DEV_MODE=true: POST /dev/token is enabled and login codes are logged when SMTP is incomplete (never enable in production)")
	}
	if len(cfg.DevUsers) > 0 {
		emails := make([]string, 0, len(cfg.DevUsers))
		for _, u := range cfg.DevUsers {
			hash, err := crypto.HashPassword(u.Password)
			if err != nil {
				return fmt.Errorf("hash dev user %s: %w", u.Email, err)
			}
			if err := st.SetPassword(ctx, u.Email, hash); err != nil {
				return fmt.Errorf("seed dev user %s: %w", u.Email, err)
			}
			if _, err := st.GetOrCreateUser(ctx, "password", u.Email); err != nil {
				return fmt.Errorf("create dev user %s: %w", u.Email, err)
			}
			emails = append(emails, u.Email)
		}
		logger.Warn("AUTH_DEV_USERS: seeded password logins", "emails", strings.Join(emails, ","))
	}

	// Background expired row purge
	go func() {
		runPurge := func() {
			pCtx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
			defer cancel()
			removed, err := st.PurgeExpired(pCtx)
			if err != nil {
				logger.Error("failed to purge expired auth rows", "err", err)
				return
			}
			if removed > 0 {
				logger.Info("purged expired auth rows", "removed", removed)
			}
		}
		runPurge()
		ticker := time.NewTicker(time.Hour)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				runPurge()
			}
		}
	}()

	publicHandler := server.New(server.Deps{
		Config:   cfg,
		Store:    st,
		Keys:     ks,
		SendCode: ui.NewCodeSender(cfg.SMTP, cfg.DisplayName, cfg.DevMode, logger),
		StaticFS: publicFS(),
		Logger:   logger,
	})
	internalHandler := server.NewInternalHandler(
		func(rctx context.Context) error {
			var one int
			return pool.QueryRow(rctx, `SELECT 1`).Scan(&one)
		},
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

	select {
	case <-ctx.Done():
		logger.Info("shutting down auth issuer")
	case err := <-errCh:
		return err
	}

	shCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	_ = pubSrv.Shutdown(shCtx)
	_ = intSrv.Shutdown(shCtx)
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

func runUserSet(args []string) error {
	if len(args) < 1 {
		return errors.New("usage: auth user set <email> [password]")
	}
	email := store.NormalizeEmail(args[0])
	if !store.IsValidEmail(email) {
		return fmt.Errorf("invalid email: %s", args[0])
	}
	var password string
	if len(args) >= 2 {
		password = args[1]
	} else if envPw := os.Getenv("USER_PASSWORD"); envPw != "" {
		password = envPw
	} else {
		fmt.Fprint(os.Stdout, "Password (min 8 chars): ")
		reader := bufio.NewReader(os.Stdin)
		line, err := reader.ReadString('\n')
		if err != nil && len(line) == 0 {
			return fmt.Errorf("read password: %w", err)
		}
		password = strings.TrimRight(line, "\r\n")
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
	hash, err := crypto.HashPassword(password)
	if err != nil {
		return err
	}
	if err := st.SetPassword(ctx, email, hash); err != nil {
		return err
	}
	userID, err := st.GetOrCreateUser(ctx, "password", email)
	if err != nil {
		return err
	}
	_ = st.RevokeUserRefreshTokens(ctx, userID)
	_ = st.RevokeRefreshTokensByEmail(ctx, email)
	fmt.Printf("Set password for %s (user_id=%s)\n", email, userID)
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
		fmt.Printf("%s  %s  (%s)\n", u.UserID, u.Email, u.CreatedAt.UTC().Format(time.RFC3339))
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

	email, err := store.NewPostgresStore(pool).DeleteUserAccount(ctx, args[0])
	if err != nil {
		return err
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
