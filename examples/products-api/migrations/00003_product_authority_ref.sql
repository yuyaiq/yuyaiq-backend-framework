-- +goose Up
ALTER TABLE public.products ADD COLUMN authority_ref uuid NOT NULL DEFAULT pg_catalog.gen_random_uuid();
ALTER TABLE public.products ALTER COLUMN authority_ref DROP DEFAULT;
ALTER TABLE public.products ADD CONSTRAINT products_authority_ref_unique UNIQUE (authority_ref);
ALTER TABLE public.products ADD CONSTRAINT products_authority_ref_nonzero
    CHECK (authority_ref <> '00000000-0000-0000-0000-000000000000');

-- +goose StatementBegin
CREATE FUNCTION public.assign_product_authority_ref() RETURNS trigger
LANGUAGE plpgsql SET search_path = pg_catalog AS $$
BEGIN
    IF TG_OP = 'INSERT' THEN
        NEW.authority_ref := pg_catalog.gen_random_uuid();
    ELSIF (NEW.tenant_id, NEW.id, NEW.authority_ref)
           IS DISTINCT FROM (OLD.tenant_id, OLD.id, OLD.authority_ref) THEN
        RAISE EXCEPTION 'Products authority identity is immutable';
    END IF;
    RETURN NEW;
END $$;
-- +goose StatementEnd

CREATE TRIGGER products_authority_ref_guard
    BEFORE INSERT OR UPDATE ON public.products
    FOR EACH ROW EXECUTE FUNCTION public.assign_product_authority_ref();

-- +goose Down
DROP TRIGGER products_authority_ref_guard ON public.products;
DROP FUNCTION public.assign_product_authority_ref();
ALTER TABLE public.products DROP COLUMN authority_ref;
