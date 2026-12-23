-- name: GetProduct :one
SELECT id, name, amount::text AS amount, currency
FROM products
WHERE tenant_id = $1 AND id = $2;

-- name: CreateProduct :exec
INSERT INTO products (tenant_id, id, name, amount, currency)
VALUES (sqlc.arg(tenant_id), sqlc.arg(id), sqlc.arg(name), sqlc.arg(amount)::text::numeric, sqlc.arg(currency));

-- name: UpdateProduct :one
UPDATE products
SET name = COALESCE(sqlc.narg(name), name),
    amount = COALESCE(sqlc.narg(amount)::text::numeric, amount),
    currency = COALESCE(sqlc.narg(currency), currency)
WHERE tenant_id = sqlc.arg(tenant_id) AND id = sqlc.arg(id)
RETURNING id, name, amount::text AS amount, currency;

-- name: DeleteProduct :execrows
DELETE FROM products WHERE tenant_id = $1 AND id = $2;
