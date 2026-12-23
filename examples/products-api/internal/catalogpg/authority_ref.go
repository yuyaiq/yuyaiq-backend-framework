package catalogpg

import (
	"context"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"

	"github.com/yuyaiq/yuyaiq-backend-framework/examples/products-api/internal/catalog"
)

// ResolveProductReference reads only the UUID, under the same tenant policy as
// other Products queries. The read-only transaction is finished before IAM.
func (c Store) ResolveProductReference(ctx context.Context, id int64) (string, error) {
	var ref pgtype.UUID
	err := c.read(ctx, func(tx pgx.Tx, tenantID int64) error {
		return tx.QueryRow(ctx, `SELECT authority_ref FROM public.products WHERE tenant_id = $1 AND id = $2`,
			tenantID, id).Scan(&ref)
	})
	if err != nil {
		return "", err
	}
	if !ref.Valid || ref.Bytes == [16]byte{} {
		return "", catalog.ErrNotFound
	}
	return ref.String(), nil
}

// GetProductAtReference never exposes a replacement row permitted only under
// the same numeric ID, and does not hold a DB connection while calling IAM.
func (c Store) GetProductAtReference(ctx context.Context, id int64, ref string) (catalog.Product, error) {
	var product catalog.Product
	var key pgtype.UUID
	if err := key.Scan(ref); err != nil || !key.Valid || key.Bytes == [16]byte{} || key.String() != ref {
		return product, catalog.ErrNotFound
	}
	err := c.read(ctx, func(tx pgx.Tx, tenantID int64) error {
		return tx.QueryRow(ctx, `SELECT id, name, amount::text, currency
			FROM public.products WHERE tenant_id = $1 AND id = $2 AND authority_ref = $3`,
			tenantID, id, key).Scan(&product.ID, &product.Name, &product.Amount, &product.Currency)
	})
	return product, err
}
