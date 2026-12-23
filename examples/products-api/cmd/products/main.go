package main

import (
	"context"
	"log"
	"log/slog"
	"os"
	"strconv"

	"github.com/yuyaiq/yuyaiq-backend-framework/core/foundation"
	"github.com/yuyaiq/yuyaiq-backend-framework/core/observe"
	"github.com/yuyaiq/yuyaiq-backend-framework/core/tenant"
	"github.com/yuyaiq/yuyaiq-backend-framework/examples/products-api"
)

func main() {
	cfg, err := foundation.LoadHTTP(os.LookupEnv)
	if err != nil {
		log.Fatal(err)
	}
	limit := int64(4)
	if raw := os.Getenv("YBF_MAX_CONNECTIONS"); raw != "" {
		var err error
		limit, err = strconv.ParseInt(raw, 10, 32)
		if err != nil || limit < 1 {
			log.Fatal("YBF_MAX_CONNECTIONS must be a positive integer")
		}
	}
	dsn := os.Getenv("YBF_DATABASE_URL")
	if dsn == "" {
		log.Fatal("YBF_DATABASE_URL is required")
	}
	var observation observe.HTTPConfig
	if raw, enabled := os.LookupEnv("YBF_LOG_LEVEL"); enabled {
		var level slog.Level
		if raw == "" || level.UnmarshalText([]byte(raw)) != nil {
			log.Fatal("YBF_LOG_LEVEL must be a valid slog level")
		}
		logger, err := observe.NewLogger(os.Stderr, observe.LogConfig{
			Service: "products", Version: os.Getenv("YBF_SERVICE_VERSION"),
			Environment: os.Getenv("YBF_ENVIRONMENT"), Level: level,
		})
		if err != nil {
			log.Fatal("invalid Products logging configuration")
		}
		observation.Logger = logger
	}
	ctx, stop := foundation.ProcessContext(context.Background())
	defer stop()
	if err := products.RunObserved(ctx, cfg, dsn, int32(limit), deny, observation); err != nil {
		log.Fatal(err)
	}
}

func deny(context.Context, string, string) (tenant.Scope, error) {
	return tenant.Scope{}, products.ErrUnauthenticated
}
