package catalogschema

import (
	"crypto/sha256"
	"fmt"
)

const CurrentVersion int64 = 3

func Verify(version int64, shape string) error {
	expected := map[int64]string{
		0: "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
		1: "09478264c4253123653c0e77a5f3b3b8786a89a312463bc99b77a4b0fad841c8",
		2: "48937f925cbc10f0485283e9bc83215fd3fb710821d9fb1f126b6d9f6a475e8b",
		3: "02f57b05860343f0ef1d5cbb06f9057358479d5a8ae0bdaa471d833c831bf4cf",
	}
	actual := fmt.Sprintf("%x", sha256.Sum256([]byte(shape)))
	if expected[version] != actual {
		return fmt.Errorf("Products schema drift at version %d, fingerprint %s", version, actual)
	}
	return nil
}

// Compare PostgreSQL's normalized structural definitions, independent of
// the role that performed migration. The approved server major is PG18.
const Shape = `
WITH tables AS (
    SELECT c.oid, c.relname, c.relrowsecurity, c.relforcerowsecurity
    FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace
    WHERE n.nspname='public' AND c.relname IN ('products','inventory','inventory_transfers','inventory_movements')
), parts AS (
    SELECT concat_ws('|', 'table', relname, relrowsecurity, relforcerowsecurity) AS item
    FROM tables
    UNION ALL
    SELECT concat_ws('|', 'column', relname, row_number() OVER (PARTITION BY t.oid ORDER BY a.attnum), a.attname, format_type(a.atttypid,a.atttypmod),
        a.attnotnull, a.attidentity, a.attgenerated, pg_get_expr(d.adbin,d.adrelid))
    FROM tables t JOIN pg_attribute a ON a.attrelid=t.oid
    LEFT JOIN pg_attrdef d ON d.adrelid=a.attrelid AND d.adnum=a.attnum
    WHERE a.attnum > 0 AND NOT a.attisdropped
    UNION ALL
    SELECT concat_ws('|', 'constraint', relname, conname, pg_get_constraintdef(c.oid), convalidated)
    FROM tables t JOIN pg_constraint c ON c.conrelid=t.oid
    UNION ALL
    SELECT concat_ws('|', 'policy', relname, polname, polcmd, polpermissive, polroles::text,
        pg_get_expr(polqual,polrelid), pg_get_expr(polwithcheck,polrelid))
    FROM tables t JOIN pg_policy p ON p.polrelid=t.oid
    UNION ALL
    SELECT concat_ws('|', 'trigger', relname, tgname, pg_get_triggerdef(g.oid), tgenabled)
    FROM tables t JOIN pg_trigger g ON g.tgrelid=t.oid WHERE NOT tgisinternal
    UNION ALL
    SELECT concat_ws('|', 'function', pg_get_functiondef(p.oid))
    FROM pg_proc p JOIN pg_namespace n ON n.oid = p.pronamespace
    WHERE n.nspname = 'public' AND p.proname = 'assign_product_authority_ref'
)
SELECT COALESCE(string_agg(item, E'\n' ORDER BY item COLLATE "C"), '') FROM parts`
