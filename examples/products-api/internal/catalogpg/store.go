// Package catalogpg implements the Products store with PostgreSQL.
package catalogpg

import (
	"context"
	"errors"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgtype"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/yuyaiq/yuyaiq-backend-framework/core/postgres"
	"github.com/yuyaiq/yuyaiq-backend-framework/core/tenant"
	"github.com/yuyaiq/yuyaiq-backend-framework/examples/products-api/internal/catalog"
	"github.com/yuyaiq/yuyaiq-backend-framework/examples/products-api/internal/catalogsql"
)

func adaptError(err error) error {
	if errors.Is(err, pgx.ErrNoRows) {
		return errors.Join(catalog.ErrNotFound, err)
	}
	var db *pgconn.PgError
	if errors.As(err, &db) && (db.Code == "23505" || db.Code == "23503") {
		return errors.Join(catalog.ErrConflict, err)
	}
	return err
}

type Store struct{ pool *pgxpool.Pool }

func New(pool *pgxpool.Pool) Store { return Store{pool: pool} }

var _ catalog.Store = Store{}

func (c Store) read(ctx context.Context, read func(pgx.Tx, int64) error) error {
	return c.transact(ctx, pgx.ReadOnly, func(tx pgx.Tx, scope tenant.Scope) error {
		return read(tx, scope.TenantID)
	})
}

func (c Store) transact(ctx context.Context, mode pgx.TxAccessMode, fn func(pgx.Tx, tenant.Scope) error) error {
	scope, ok := tenant.FromContext(ctx)
	if !ok {
		return catalog.ErrForbidden
	}
	unit := postgres.Transaction{
		Options:        pgx.TxOptions{AccessMode: mode, IsoLevel: pgx.ReadCommitted},
		CleanupTimeout: time.Second,
		Retry:          true,
	}
	err := unit.Run(ctx, c.pool, func(ctx context.Context, tx pgx.Tx) error {
		if err := postgres.SetLocalTenant(ctx, tx, "ybf.tenant_id", scope.TenantID); err != nil {
			return err
		}
		return fn(tx, scope)
	})
	return adaptError(err)
}

func (c Store) GetProduct(ctx context.Context, id int64) (catalog.Product, error) {
	var product catalog.Product
	err := c.read(ctx, func(tx pgx.Tx, tenantID int64) error {
		row, err := catalogsql.New(tx).GetProduct(ctx, catalogsql.GetProductParams{TenantID: tenantID, ID: id})
		product = catalog.Product{ID: row.ID, Name: row.Name, Amount: row.Amount, Currency: row.Currency}
		return err
	})
	return product, err
}

func (c Store) ListProducts(ctx context.Context, params catalog.Search) (catalog.Page, error) {
	order := "id"
	if params.Sort == "name" {
		order = "name, id"
	}
	query := `SELECT id, name, amount::text, currency
FROM products WHERE tenant_id = $1 AND strpos(name, $2) > 0
ORDER BY ` + order + ` LIMIT $3 OFFSET $4`
	limit := params.Limit
	page := catalog.Page{}
	err := c.read(ctx, func(tx pgx.Tx, tenantID int64) error {
		rows, err := tx.Query(ctx, query, tenantID, params.Query, limit+1, params.Offset)
		if err != nil {
			return err
		}
		products, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (catalog.Product, error) {
			var p catalog.Product
			err := row.Scan(&p.ID, &p.Name, &p.Amount, &p.Currency)
			return p, err
		})
		if err != nil {
			return err
		}
		page.Rows = products
		page.HasMore = len(products) > int(limit)
		if page.HasMore {
			page.Rows = products[:limit]
		}
		return nil
	})
	return page, err
}

func (c Store) CreateProduct(ctx context.Context, input catalog.Product) error {
	return c.transact(ctx, pgx.ReadWrite, func(tx pgx.Tx, scope tenant.Scope) error {
		return catalogsql.New(tx).CreateProduct(ctx, catalogsql.CreateProductParams{
			TenantID: scope.TenantID, ID: input.ID, Name: input.Name, Amount: input.Amount, Currency: input.Currency,
		})
	})
}

func patchText(field *string) pgtype.Text {
	if field == nil {
		return pgtype.Text{}
	}
	return pgtype.Text{String: *field, Valid: true}
}

func (c Store) UpdateProduct(ctx context.Context, id int64, patch catalog.ProductPatch) (catalog.Product, error) {
	var result catalog.Product
	err := c.transact(ctx, pgx.ReadWrite, func(tx pgx.Tx, scope tenant.Scope) error {
		row, err := catalogsql.New(tx).UpdateProduct(ctx, catalogsql.UpdateProductParams{
			TenantID: scope.TenantID, ID: id, Name: patchText(patch.Name),
			Amount: patchText(patch.Amount), Currency: patchText(patch.Currency),
		})
		result = catalog.Product{ID: row.ID, Name: row.Name, Amount: row.Amount, Currency: row.Currency}
		return err
	})
	return result, err
}

func (c Store) DeleteProduct(ctx context.Context, id int64) error {
	return c.transact(ctx, pgx.ReadWrite, func(tx pgx.Tx, scope tenant.Scope) error {
		count, err := catalogsql.New(tx).DeleteProduct(ctx, catalogsql.DeleteProductParams{TenantID: scope.TenantID, ID: id})
		if err == nil && count == 0 {
			return catalog.ErrNotFound
		}
		return err
	})
}

func bindCaller(ctx context.Context, tx pgx.Tx, scope tenant.Scope) error {
	_, err := tx.Exec(ctx, "SELECT set_config('ybf.caller_id', $1, true)", scope.CallerID)
	return err
}

func transferReceipt(ctx context.Context, tx pgx.Tx, scope tenant.Scope, key string) (catalog.Transfer, error) {
	var receipt catalog.Transfer
	err := tx.QueryRow(ctx, `SELECT product_id,source_id,destination_id,quantity FROM inventory_transfers
WHERE tenant_id=$1 AND caller_id=$2 AND transfer_key=$3`, scope.TenantID, scope.CallerID, key).
		Scan(&receipt.ProductID, &receipt.SourceID, &receipt.DestinationID, &receipt.Quantity)
	return receipt, err
}

func (c Store) GetTransfer(ctx context.Context, key string) (catalog.Transfer, error) {
	var receipt catalog.Transfer
	err := c.transact(ctx, pgx.ReadOnly, func(tx pgx.Tx, scope tenant.Scope) error {
		if err := bindCaller(ctx, tx, scope); err != nil {
			return err
		}
		var err error
		receipt, err = transferReceipt(ctx, tx, scope, key)
		return err
	})
	return receipt, err
}

func (c Store) PutTransfer(ctx context.Context, key string, input catalog.Transfer) error {
	return c.transact(ctx, pgx.ReadWrite, func(tx pgx.Tx, scope tenant.Scope) error {
		if err := bindCaller(ctx, tx, scope); err != nil {
			return err
		}
		claimed, err := tx.Exec(ctx, `INSERT INTO inventory_transfers
	(tenant_id, caller_id, transfer_key, product_id, source_id, destination_id, quantity)
	VALUES ($1,$2,$3,$4,$5,$6,$7) ON CONFLICT (tenant_id,caller_id,transfer_key) DO NOTHING`,
			scope.TenantID, scope.CallerID, key, input.ProductID, input.SourceID, input.DestinationID, input.Quantity)
		if err != nil {
			return err
		}
		if claimed.RowsAffected() == 0 {
			receipt, err := transferReceipt(ctx, tx, scope, key)
			if err == nil && receipt != input {
				return catalog.ErrKeyConflict
			}
			return err
		}
		return applyTransfer(ctx, tx, scope, key, input)
	})
}

func applyTransfer(ctx context.Context, tx pgx.Tx, scope tenant.Scope, key string, input catalog.Transfer) error {
	rows, err := tx.Query(ctx, `SELECT location_id,quantity FROM inventory
WHERE tenant_id=$1 AND product_id=$2 AND location_id IN ($3,$4)
ORDER BY location_id FOR UPDATE`, scope.TenantID, input.ProductID, input.SourceID, input.DestinationID)
	if err != nil {
		return err
	}
	balances := make(map[int64]int64, 2)
	for rows.Next() {
		var location, quantity int64
		if err := rows.Scan(&location, &quantity); err != nil {
			rows.Close()
			return err
		}
		balances[location] = quantity
	}
	if err := rows.Err(); err != nil {
		return err
	}
	if len(balances) != 2 {
		return pgx.ErrNoRows
	}
	if err := input.CheckBalances(balances[input.SourceID], balances[input.DestinationID]); err != nil {
		return err
	}
	tag, err := tx.Exec(ctx, `WITH updated AS (
	UPDATE inventory SET quantity=quantity+CASE WHEN location_id=$3 THEN -$5::bigint ELSE $5::bigint END
	WHERE tenant_id=$1 AND product_id=$2 AND location_id IN ($3,$4)
	RETURNING tenant_id, product_id, location_id
)
INSERT INTO inventory_movements (tenant_id,caller_id,transfer_key,product_id,location_id,delta)
SELECT tenant_id,$6,$7,product_id,location_id,CASE WHEN location_id=$3 THEN -$5::bigint ELSE $5::bigint END
FROM updated`, scope.TenantID, input.ProductID, input.SourceID, input.DestinationID, input.Quantity, scope.CallerID, key)
	if err == nil && tag.RowsAffected() != 2 {
		return catalog.ErrStock
	}
	return err
}
