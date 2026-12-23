package main

import (
	"fmt"
	"sort"
	"strings"
)

const (
	connectedContract     = "warehouse-read/1"
	connectedCRUDContract = "warehouse-crud/1"
)

func (s backendSpec) WarehouseCRUD() bool { return s.Contract == connectedCRUDContract }
func (s backendSpec) CRUD() bool          { return s.WarehouseCRUD() || s.Generic() }
func (s backendSpec) Connected() bool     { return s.Contract == connectedContract || s.CRUD() }

func validateConnected(s backendSpec) error {
	if s.Generic() {
		return validateGenericResource(s)
	}
	if s.Contract == "" {
		return nil
	}
	fail := fmt.Errorf("%q is not a supported contract for this Warehouse declaration", s.Contract)
	if !s.Connected() || s.Name != "warehouse" || len(s.Resources) != 1 {
		return fail
	}
	r := s.Resources[0]
	required := []string{"list", "get"}
	if s.CRUD() {
		required = operations
	}
	if r.Name != "warehouse" || len(r.Operations) != len(required) || len(r.Fields) != 4 {
		return fail
	}
	for _, op := range required {
		if r.Operations[op] != "warehouse."+op {
			return fail
		}
	}
	for _, f := range r.Fields {
		if !f.Required || f.Unique {
			return fail
		}
		switch f.Name {
		case "code", "description":
			if f.Type != "string" || f.MinLength == nil || *f.MinLength != 1 || *f.MaxLength != 65 {
				return fail
			}
		case "capacity":
			if f.Type != "integer" || *f.Minimum != 0 || *f.Maximum != 100000 {
				return fail
			}
		case "enabled":
			if f.Type != "boolean" {
				return fail
			}
		default:
			return fail
		}
	}
	return nil
}

func (r backendResource) Searchable() bool {
	for _, f := range r.Fields {
		if f.Type == "string" {
			return true
		}
	}
	return false
}

func (r backendResource) SortBound() int {
	lengths := make([]int, 0, len(r.Fields))
	for _, f := range r.Fields {
		lengths = append(lengths, len(f.Name)+5)
	}
	sort.Sort(sort.Reverse(sort.IntSlice(lengths)))
	n := min(4, len(lengths))
	total := n - 1
	for _, l := range lengths[:n] {
		total += l
	}
	return total
}

func connectedParameters(r backendResource, generic bool) []object {
	params := []object{
		{"name": "offset", "in": "query", "required": true, "schema": integer("int32", 0, 10000)},
		{"name": "limit", "in": "query", "required": true, "schema": integer("int32", 1, 50)},
	}
	if !generic || r.Searchable() {
		params = append(params, object{"name": "search", "in": "query", "schema": object{"type": "string", "minLength": 1, "maxLength": 80}, "description": "Literal substring; case folding uses PostgreSQL lower with C collation (ASCII). No Unicode normalization or accent folding."})
	}
	names, bound, extra := "code|description|capacity|enabled", 67, 3
	if generic {
		fields := make([]string, 0, len(r.Fields))
		for _, f := range r.Fields {
			fields = append(fields, f.Name)
		}
		names, bound, extra = strings.Join(fields, "|"), r.SortBound(), min(4, len(fields))-1
	}
	pat := fmt.Sprintf("^(%s):(asc|desc)(,(%s):(asc|desc)){0,%d}$", names, names, extra)
	return append(params, object{"name": "sort", "in": "query", "schema": object{"type": "string", "maxLength": bound, "pattern": pat}, "description": "Comma-separated unique field:direction keys. Text uses C collation. ID ascending breaks ties."})
}

func connectedQuery(r backendResource, generic bool) string {
	var order []string
	for i := 1; i <= 4; i++ {
		for _, f := range r.Fields {
			col := f.SQL()
			if f.Type == "string" {
				col += ` COLLATE "C"`
			}
			for _, direction := range []string{"asc", "desc"} {
				order = append(order, fmt.Sprintf("CASE WHEN sqlc.arg(sort_%d)::text = '%s:%s' THEN %s END %s", i, f.Name, direction, col, strings.ToUpper(direction)))
			}
		}
	}
	order = append(order, "id ASC")
	predicate := `sqlc.arg(search)::text = '' OR strpos(lower("f_code" COLLATE "C"), lower(sqlc.arg(search)::text COLLATE "C"))>0 OR strpos(lower("f_description" COLLATE "C"), lower(sqlc.arg(search)::text COLLATE "C"))>0`
	if generic {
		parts := []string{`sqlc.arg(search)::text = ''`}
		for _, f := range r.Fields {
			if f.Type == "string" {
				parts = append(parts, fmt.Sprintf(`strpos(lower(%s COLLATE "C"), lower(sqlc.arg(search)::text COLLATE "C"))>0`, f.SQL()))
			}
		}
		predicate = strings.Join(parts, " OR ")
	}
	return fmt.Sprintf(`-- name: List%s :many
SELECT * FROM %s WHERE tenant_id=sqlc.arg(tenant_id)::bigint AND
 (%s)
 ORDER BY %s LIMIT sqlc.arg(page_size)::int OFFSET sqlc.arg(page_offset)::int;

`, r.Go(), r.SQL(), predicate, strings.Join(order, ",\n "))
}

func connectedListHandler(n, fn string, searchable, multi bool, path string) string {
	search := "params.Search.Value"
	if !searchable {
		search = `""`
	}
	sortArg := ""
	if multi {
		sortArg = fmt.Sprintf(", multiContracts[%q]", path)
	}
	return fmt.Sprintf(`keys := [4]string{}
if params.Sort.Set {var ok bool; keys,ok=splitConnectedSort(params.Sort.Value%s);if !ok{return nil,errConnectedInput}}
result:=api.%sPage{Rows:make([]api.%s,0)}
err:=a.do(ctx,request,nil,func(ctx context.Context,q *db.Queries,tid int64)error{
 rows,e:=q.%s(ctx,db.%sParams{TenantID:tid,Search:%s,Sort1:keys[0],Sort2:keys[1],Sort3:keys[2],Sort4:keys[3],PageSize:params.Limit+1,PageOffset:params.Offset})
 if e!=nil{return e}
 if len(rows)>int(params.Limit){result.HasMore=true; rows=rows[:params.Limit]}
 for _,row:=range rows{result.Rows=append(result.Rows,wire%s(row))}
 return nil
})
if err!=nil{return nil,err};return &result,nil
}
`, sortArg, n, n, fn, fn, search, n)
}
