package main

import (
	"context"
	"log"
	"os"
	"time"

	"github.com/yuyaiq/yuyaiq-backend-framework/examples/products-api/migrations"
)

func main() {
	dsn := os.Getenv("YBF_MIGRATION_DATABASE_URL")
	if dsn == "" {
		log.Fatal("YBF_MIGRATION_DATABASE_URL is required")
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	if err := migrations.Migrate(ctx, dsn); err != nil {
		log.Fatal(err)
	}
}
