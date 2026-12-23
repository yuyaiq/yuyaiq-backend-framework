-- +goose Up
CREATE TABLE products (
    tenant_id bigint NOT NULL CHECK (tenant_id > 0),
    id bigint NOT NULL CHECK (id > 0),
    name text NOT NULL,
    amount numeric(18,2) NOT NULL CHECK (amount >= 0 AND amount <> 'NaN'::numeric),
    currency text NOT NULL CHECK (currency ~ '^[A-Z]{3}$'),
    PRIMARY KEY (tenant_id, id)
);

ALTER TABLE products ENABLE ROW LEVEL SECURITY;
ALTER TABLE products FORCE ROW LEVEL SECURITY;
CREATE POLICY products_tenant ON products
    USING (tenant_id = NULLIF(current_setting('ybf.tenant_id', true), '')::bigint);

-- +goose Down
DROP TABLE products;
