package db

import (
	"context"
	"fmt"
	"os"
	"strings"
	"testing"

	"github.com/oklog/ulid/v2"
)

func TestMigrateSchemaIdempotent(t *testing.T) {
	dsn := strings.TrimSpace(os.Getenv("AUTH_TEST_DATABASE_URL"))
	if dsn == "" {
		t.Skip("AUTH_TEST_DATABASE_URL not set")
	}
	ctx := context.Background()
	schema := "test_auth_mig_" + strings.ToLower(ulid.Make().String()[:10])
	pool, err := ConnectSchema(ctx, dsn, schema)
	if err != nil {
		t.Fatalf("ConnectSchema: %v", err)
	}
	defer func() {
		_, _ = pool.Exec(context.Background(), fmt.Sprintf("DROP SCHEMA IF EXISTS %s CASCADE", schema))
		pool.Close()
	}()

	if err := MigrateSchema(ctx, pool, schema); err != nil {
		t.Fatalf("first MigrateSchema: %v", err)
	}
	if err := MigrateSchema(ctx, pool, schema); err != nil {
		t.Fatalf("second MigrateSchema (idempotent): %v", err)
	}
}
