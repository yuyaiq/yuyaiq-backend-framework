-- +goose Up
CREATE TABLE inventory (
    tenant_id bigint NOT NULL,
    product_id bigint NOT NULL,
    location_id bigint NOT NULL CHECK (location_id > 0),
    quantity bigint NOT NULL CHECK (quantity >= 0),
    PRIMARY KEY (tenant_id, product_id, location_id),
    FOREIGN KEY (tenant_id, product_id) REFERENCES products (tenant_id, id)
);

CREATE TABLE inventory_transfers (
    tenant_id bigint NOT NULL,
    caller_id text NOT NULL,
    transfer_key text NOT NULL,
    product_id bigint NOT NULL,
    source_id bigint NOT NULL,
    destination_id bigint NOT NULL,
    quantity bigint NOT NULL CHECK (quantity > 0),
    PRIMARY KEY (tenant_id, caller_id, transfer_key),
    CHECK (source_id <> destination_id)
);

CREATE TABLE inventory_movements (
    tenant_id bigint NOT NULL,
    caller_id text NOT NULL,
    transfer_key text NOT NULL,
    product_id bigint NOT NULL,
    location_id bigint NOT NULL,
    delta bigint NOT NULL CHECK (delta <> 0),
    PRIMARY KEY (tenant_id, caller_id, transfer_key, location_id),
    FOREIGN KEY (tenant_id, caller_id, transfer_key)
        REFERENCES inventory_transfers (tenant_id, caller_id, transfer_key),
    FOREIGN KEY (tenant_id, product_id, location_id)
        REFERENCES inventory (tenant_id, product_id, location_id)
);

ALTER TABLE inventory ENABLE ROW LEVEL SECURITY;
ALTER TABLE inventory FORCE ROW LEVEL SECURITY;
CREATE POLICY inventory_tenant ON inventory
    USING (tenant_id = NULLIF(current_setting('ybf.tenant_id', true), '')::bigint);

ALTER TABLE inventory_transfers ENABLE ROW LEVEL SECURITY;
ALTER TABLE inventory_transfers FORCE ROW LEVEL SECURITY;
CREATE POLICY inventory_transfers_caller ON inventory_transfers
    USING (tenant_id = NULLIF(current_setting('ybf.tenant_id', true), '')::bigint
           AND caller_id = current_setting('ybf.caller_id', true));

ALTER TABLE inventory_movements ENABLE ROW LEVEL SECURITY;
ALTER TABLE inventory_movements FORCE ROW LEVEL SECURITY;
CREATE POLICY inventory_movements_caller ON inventory_movements
    USING (tenant_id = NULLIF(current_setting('ybf.tenant_id', true), '')::bigint
           AND caller_id = current_setting('ybf.caller_id', true));

-- +goose Down
DROP TABLE inventory_movements;
DROP TABLE inventory_transfers;
DROP TABLE inventory;
