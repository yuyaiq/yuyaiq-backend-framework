package catalog

import (
	"context"
	"errors"
	"math"
	"testing"
)

type recordingStore struct {
	Store
	created     Product
	updated     ProductPatch
	transferred Transfer
}

func (s *recordingStore) CreateProduct(_ context.Context, p Product) error {
	s.created = p
	return nil
}

func (s *recordingStore) UpdateProduct(_ context.Context, id int64, p ProductPatch) (Product, error) {
	s.updated = p
	return Product{ID: id}, nil
}

func (s *recordingStore) PutTransfer(_ context.Context, _ string, tr Transfer) error {
	s.transferred = tr
	return nil
}

func TestMutationRulesBeforePersistence(t *testing.T) {
	store := new(recordingStore)
	svc := New(store)
	ctx := t.Context()
	blank := "  "
	if err := svc.CreateProduct(ctx, Product{ID: 1, Name: blank}); !errors.Is(err, ErrInvalid) {
		t.Fatalf("blank name: %v", err)
	}
	if _, err := svc.UpdateProduct(ctx, 1, ProductPatch{}); !errors.Is(err, ErrInvalid) {
		t.Fatalf("empty patch: %v", err)
	}
	if _, err := svc.UpdateProduct(ctx, 1, ProductPatch{Name: &blank}); !errors.Is(err, ErrInvalid) {
		t.Fatalf("blank patch: %v", err)
	}
	if err := svc.PutTransfer(ctx, "key", Transfer{ProductID: 1, SourceID: 5, DestinationID: 5, Quantity: 1}); !errors.Is(err, ErrInvalid) {
		t.Fatalf("same location: %v", err)
	}
	if store.created.ID != 0 || store.updated != (ProductPatch{}) || store.transferred != (Transfer{}) {
		t.Fatal("invalid operation reached storage")
	}
	p := Product{ID: 1, Name: "Item", Amount: "1.00", Currency: "PEN"}
	if err := svc.CreateProduct(ctx, p); err != nil || store.created != p {
		t.Fatalf("valid create: %v, %+v", err, store.created)
	}
	if _, err := svc.UpdateProduct(ctx, 1, ProductPatch{Name: &p.Name}); err != nil || store.updated.Name != &p.Name {
		t.Fatalf("valid patch: %v", err)
	}
	tr := Transfer{ProductID: 1, SourceID: 5, DestinationID: 6, Quantity: 1}
	if err := svc.PutTransfer(ctx, "key", tr); err != nil || store.transferred != tr {
		t.Fatalf("valid transfer: %v", err)
	}
	if err := tr.CheckBalances(1, math.MaxInt64-1); err != nil {
		t.Fatalf("valid balances: %v", err)
	}
	if err := tr.CheckBalances(0, 0); !errors.Is(err, ErrStock) {
		t.Fatalf("stock underflow: %v", err)
	}
	if err := tr.CheckBalances(1, math.MaxInt64); !errors.Is(err, ErrStock) {
		t.Fatalf("stock overflow: %v", err)
	}
}
