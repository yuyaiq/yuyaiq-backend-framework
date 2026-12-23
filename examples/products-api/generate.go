package products

//go:generate go run github.com/ogen-go/ogen/cmd/ogen@v1.26.0 -config ogen.yaml -target internal/api -package api -clean openapi.yaml
//go:generate go run github.com/sqlc-dev/sqlc/cmd/sqlc@v1.31.1 generate
