package products

import (
	"context"
	"errors"

	"github.com/yuyaiq/yuyaiq-backend-framework/examples/products-api/internal/api"
	"github.com/yuyaiq/yuyaiq-backend-framework/examples/products-api/internal/catalog"
)

type productReadStore interface {
	ResolveProductReference(context.Context, int64) (string, error)
	GetProductAtReference(context.Context, int64, string) (catalog.Product, error)
}

type catalogHTTP struct {
	exact               productReadStore
	service             catalog.Service
	requireReadDecision bool
}

var _ api.Handler = catalogHTTP{}

func productResponse(p catalog.Product) api.Product {
	return api.Product{ID: p.ID, Name: p.Name, Amount: p.Amount, Currency: p.Currency}
}

func (h catalogHTTP) GetProduct(ctx context.Context, params api.GetProductParams) (api.GetProductRes, error) {
	if h.requireReadDecision {
		check, _ := ctx.Value(productReadDecisionKey{}).(ProductReadDecision)
		if check == nil {
			return nil, errReadAuthorityUnavailable
		}
		// Never send the closure holding IAM credentials to the data layer.
		ctx = context.WithValue(ctx, productReadDecisionKey{}, ProductReadDecision(nil))
		ref, err := h.exact.ResolveProductReference(ctx, params.ID)
		if errors.Is(err, catalog.ErrNotFound) {
			return nil, ErrForbidden
		}
		if err != nil {
			return nil, errReadAuthorityUnavailable
		}
		allowed, err := check(ctx, ref)
		switch {
		case errors.Is(err, ErrUnauthenticated):
			return nil, ErrUnauthenticated
		case errors.Is(err, ErrForbidden):
			return nil, ErrForbidden
		case err != nil:
			return nil, errReadAuthorityUnavailable
		case !allowed:
			return nil, ErrForbidden
		}
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		// Match the same row incarnation even if another transaction deleted
		// and recreated this tenant-local ID while IAM was deciding.
		p, err := h.exact.GetProductAtReference(ctx, params.ID, ref)
		if errors.Is(err, catalog.ErrNotFound) {
			return nil, ErrForbidden
		}
		if err != nil {
			return nil, err
		}
		result := productResponse(p)
		return &result, nil
	}
	p, err := h.service.GetProduct(ctx, params.ID)
	if err != nil {
		return nil, err
	}
	result := productResponse(p)
	return &result, nil
}

func (h catalogHTTP) ListProducts(ctx context.Context, params api.ListProductsParams) (api.ListProductsRes, error) {
	p, err := h.service.ListProducts(ctx, catalog.Search{Query: params.Q.Or(""), Sort: string(params.Sort.Or("id")), Limit: params.Limit.Or(25), Offset: params.Offset.Or(0)})
	if err != nil {
		return nil, err
	}
	result := api.ProductPage{Rows: make([]api.Product, len(p.Rows)), HasMore: p.HasMore}
	for i, row := range p.Rows {
		result.Rows[i] = productResponse(row)
	}
	return &result, nil
}

func (h catalogHTTP) CreateProduct(ctx context.Context, input *api.Product) (api.CreateProductRes, error) {
	if err := h.service.CreateProduct(ctx, catalog.Product{ID: input.ID, Name: input.Name, Amount: input.Amount, Currency: input.Currency}); err != nil {
		return nil, err
	}
	return input, nil
}

func field[T any](v T, set bool) *T {
	if !set {
		return nil
	}
	return &v
}

func (h catalogHTTP) UpdateProduct(ctx context.Context, input *api.ProductPatch, params api.UpdateProductParams) (api.UpdateProductRes, error) {
	patch := catalog.ProductPatch{Name: field(input.Name.Get()), Amount: field(input.Amount.Get()), Currency: field(input.Currency.Get())}
	p, err := h.service.UpdateProduct(ctx, params.ID, patch)
	if err != nil {
		return nil, err
	}
	result := productResponse(p)
	return &result, nil
}

func (h catalogHTTP) DeleteProduct(ctx context.Context, params api.DeleteProductParams) (api.DeleteProductRes, error) {
	if err := h.service.DeleteProduct(ctx, params.ID); err != nil {
		return nil, err
	}
	return &api.DeleteProductNoContent{}, nil
}

func (h catalogHTTP) GetTransfer(ctx context.Context, params api.GetTransferParams) (api.GetTransferRes, error) {
	t, err := h.service.GetTransfer(ctx, params.Key)
	if err != nil {
		return nil, err
	}
	return &api.Transfer{ProductId: t.ProductID, SourceId: t.SourceID, DestinationId: t.DestinationID, Quantity: t.Quantity}, nil
}

func (h catalogHTTP) PutTransfer(ctx context.Context, input *api.Transfer, params api.PutTransferParams) (api.PutTransferRes, error) {
	t := catalog.Transfer{ProductID: input.ProductId, SourceID: input.SourceId, DestinationID: input.DestinationId, Quantity: input.Quantity}
	if err := h.service.PutTransfer(ctx, params.Key, t); err != nil {
		return nil, err
	}
	return input, nil
}
