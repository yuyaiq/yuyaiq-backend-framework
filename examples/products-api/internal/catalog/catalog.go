// Package catalog owns the Products use cases, independent of HTTP and SQL.
package catalog

import (
	"context"
	"errors"
	"math"
	"strings"
)

var (
	ErrForbidden   = errors.New("caller is forbidden")
	ErrInvalid     = errors.New("invalid mutation")
	ErrStock       = errors.New("invalid inventory balance")
	ErrKeyConflict = errors.New("transfer key conflict")
	ErrNotFound    = errors.New("catalog resource not found")
	ErrConflict    = errors.New("catalog data conflict")
)

type Product struct {
	ID                     int64
	Name, Amount, Currency string
}

type ProductPatch struct {
	Name, Amount, Currency *string
}

type Search struct {
	Query, Sort   string
	Limit, Offset int32
}

type Page struct {
	Rows    []Product
	HasMore bool
}

type Transfer struct {
	ProductID, SourceID, DestinationID, Quantity int64
}

// CheckBalances is applied after the store locks both inventory rows.
func (t Transfer) CheckBalances(source, destination int64) error {
	if source < t.Quantity || destination > math.MaxInt64-t.Quantity {
		return ErrStock
	}
	return nil
}

// Store is the persistence contract for the Products use cases. PutTransfer
// claims the key and commits the receipt and both movements atomically.
type Store interface {
	GetProduct(context.Context, int64) (Product, error)
	ListProducts(context.Context, Search) (Page, error)
	CreateProduct(context.Context, Product) error
	UpdateProduct(context.Context, int64, ProductPatch) (Product, error)
	DeleteProduct(context.Context, int64) error
	GetTransfer(context.Context, string) (Transfer, error)
	PutTransfer(context.Context, string, Transfer) error
}

type Service struct{ store Store }

func New(store Store) Service { return Service{store: store} }

func (s Service) GetProduct(ctx context.Context, id int64) (Product, error) {
	return s.store.GetProduct(ctx, id)
}

func (s Service) ListProducts(ctx context.Context, query Search) (Page, error) {
	return s.store.ListProducts(ctx, query)
}

func validName(name string) bool {
	return strings.TrimSpace(name) != "" && !strings.ContainsRune(name, 0)
}

func (s Service) CreateProduct(ctx context.Context, input Product) error {
	if !validName(input.Name) {
		return ErrInvalid
	}
	return s.store.CreateProduct(ctx, input)
}

func (s Service) UpdateProduct(ctx context.Context, id int64, patch ProductPatch) (Product, error) {
	if patch.Name == nil && patch.Amount == nil && patch.Currency == nil ||
		patch.Name != nil && !validName(*patch.Name) {
		return Product{}, ErrInvalid
	}
	return s.store.UpdateProduct(ctx, id, patch)
}

func (s Service) DeleteProduct(ctx context.Context, id int64) error {
	return s.store.DeleteProduct(ctx, id)
}

func (s Service) GetTransfer(ctx context.Context, key string) (Transfer, error) {
	return s.store.GetTransfer(ctx, key)
}

func (s Service) PutTransfer(ctx context.Context, key string, input Transfer) error {
	if input.SourceID == input.DestinationID || input.Quantity <= 0 {
		return ErrInvalid
	}
	return s.store.PutTransfer(ctx, key, input)
}
