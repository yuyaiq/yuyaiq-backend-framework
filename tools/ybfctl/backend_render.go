package main

import (
	"bytes"
	"embed"
	"encoding/json"
	"fmt"
	"slices"
	"sort"
	"strconv"
	"strings"
	"text/template"
)

//go:embed backend-templates/*
var backendTemplates embed.FS

type object map[string]any

func ref(name string) object        { return object{"$ref": "#/components/schemas/" + name} }
func jsonContent(schema any) object { return object{"application/json": object{"schema": schema}} }
func response(schema any) object {
	r := object{"description": "Success"}
	if schema != nil {
		r["content"] = jsonContent(schema)
	}
	return r
}
func integer(format string, min, max int64) object {
	return object{"type": "integer", "format": format, "minimum": min, "maximum": max}
}
func fieldSchema(f backendField) object {
	switch f.Type {
	case "string":
		s := object{"type": "string", "maxLength": *f.MaxLength}
		if f.MinLength != nil {
			s["minLength"] = *f.MinLength
		}
		return s
	case "reference":
		return object{"type": "string", "minLength": 1, "maxLength": 16, "pattern": "^[1-9][0-9]{0,15}$", "description": "Canonical positive target ID in the authorized tenant (maximum 9007199254740991)."}
	case "integer":
		s := integer("int64", *f.Minimum, *f.Maximum)
		return s
	default:
		return object{"type": "boolean"}
	}
}

func openBackendAPI(p backendPlan) ([]byte, error) {
	schemas := object{"Fault": object{"type": "object", "required": []string{"code"}, "properties": object{"code": object{"type": "string"}}}}
	paths := object{}
	var id any = integer("int64", 1, 9007199254740991)
	if p.Application.Connected() {
		id = object{"type": "string", "minLength": 1, "maxLength": 16, "pattern": "^[1-9][0-9]{0,15}$", "description": "Canonical positive decimal, maximum 9007199254740991. IDs are scoped to the authorized tenant."}
	}
	for _, r := range p.Application.Resources {
		name := r.Go()
		props := object{"id": id}
		must := []string{"id"}
		for _, f := range r.Fields {
			props[f.Name] = fieldSchema(f)
			if f.Type == "reference" {
				props[f.Name].(object)["x-yuyaiq-reference-target"] = p.Application.referenceTarget(r.Name, f.Name)
			}
			if f.Required {
				must = append(must, f.Name)
			}
		}
		schemas[name] = object{"type": "object", "additionalProperties": false, "required": must, "properties": props}
		if r.Has("create") {
			schemas[name+"Create"] = schemas[name]
		}
		if r.Has("update") || (p.Application.CRUD() && r.Has("create")) {
			update := object{}
			for k, v := range props {
				if k != "id" {
					update[k] = v
				}
			}
			dto := object{"type": "object", "additionalProperties": false, "required": must[1:], "properties": update}
			if r.Has("update") {
				if p.Application.Relational() {
					schemas[name+"Update"] = object{"type": "object", "additionalProperties": false, "minProperties": 1, "properties": update}
				} else {
					schemas[name+"Update"] = dto
				}
			}
			if p.Application.CRUD() && r.Has("create") {
				schemas[name+"Create"] = dto
			}
		}
		collection, item := object{}, object{}
		param := func(n, where string, s any) object {
			return object{"name": n, "in": where, "required": true, "schema": s}
		}
		for _, op := range operations {
			if !r.Has(op) {
				continue
			}
			s := object{"operationId": title(op) + name, "x-ybf-authorization-action": r.Operations[op]}
			var ok any = ref(name)
			code := "200"
			switch op {
			case "list":
				s["parameters"] = []object{param("after", "query", integer("int64", 0, 9007199254740991)), param("limit", "query", integer("int32", 1, 100))}
				ok = object{"type": "array", "items": ok}
				if p.Application.Connected() {
					schemas[name+"Page"] = object{"type": "object", "additionalProperties": false, "required": []string{"rows", "hasMore"}, "properties": object{"rows": object{"type": "array", "maxItems": 50, "items": ref(name)}, "hasMore": object{"type": "boolean"}}}
					s["parameters"] = connectedParameters(r, p.Application.Generic())
					s["description"] = "Tenant-scoped literal case-insensitive substring search on code and description, before pagination. Sort keys are applied in sequence, then ID ascending; no snapshot across requests. Out-of-range valid offsets return an empty page."
					if p.Application.Generic() {
						s["description"] = "Tenant-scoped page; optional literal ASCII-folded search across declared text fields. Sort keys are applied in sequence, then ID ascending; no snapshot across requests."
						if !r.Searchable() {
							s["description"] = "Tenant-scoped page; no text fields are declared. Sort keys are applied in sequence, then ID ascending; no snapshot across requests."
						}
					}
					ok = ref(name + "Page")
				}
				collection["get"] = s
			case "create":
				code = "201"
				collection["post"] = s
			case "get":
				item["get"] = s
			case "update":
				if p.Application.CRUD() {
					item["patch"] = s
					s["description"] = "Atomically replaces all four editable fields. This is neither JSON Patch nor JSON Merge Patch; the request must include all editable fields."
					if p.Application.Generic() {
						s["description"] = "Atomically replaces all editable fields. This is neither JSON Patch nor JSON Merge Patch; the request must include all editable fields."
					}
					if p.Application.Relational() {
						s["description"] = "Updates supplied fields atomically. Omitted fields are unchanged; null and empty patches are rejected."
					}
				} else {
					item["put"] = s
				}
			case "delete":
				code = "204"
				ok = nil
				item["delete"] = s
			}
			if op == "create" || op == "update" {
				s["requestBody"] = object{"required": true, "content": jsonContent(ref(name + title(op)))}
			}
			if op == "get" || op == "update" || op == "delete" {
				s["parameters"] = []object{param("id", "path", id)}
			}
			s["responses"] = object{code: response(ok), "default": object{"description": "Sanitized error", "content": jsonContent(ref("Fault"))}}
			if p.Application.Relational() && (op == "create" || op == "update" || op == "delete") {
				s["x-yuyaiq-relationship-error"] = object{"status": 409, "code": "reference-conflict"}
			}
		}
		if len(collection) > 0 {
			paths[r.URL()] = collection
		}
		if len(item) > 0 {
			paths[r.URL()+"/{id}"] = item
		}
	}
	info := object{"title": p.Application.Name, "version": "1.0.0"}
	if p.Application.Connected() {
		info["x-yuyaiq-contract"] = p.Application.Contract
	}
	if p.Application.Relational() {
		info["x-yuyaiq-relationships"] = p.Application.Relationships
	}
	return json.MarshalIndent(object{
		"openapi": "3.0.3", "info": info,
		"components": object{"securitySchemes": object{"credential": object{"type": "http", "scheme": "bearer"}}, "schemas": schemas},
		"security":   []object{{"credential": []string{}}}, "paths": paths,
	}, "", "  ")
}

func backendSQL(s backendSpec) (string, string, string) {
	schema := `-- +goose Up
CREATE SCHEMA app;
REVOKE ALL ON SCHEMA app FROM PUBLIC;
CREATE TABLE app.tenant_access (login name NOT NULL, tenant_id bigint NOT NULL CHECK (tenant_id > 0), PRIMARY KEY(login, tenant_id));
-- +goose StatementBegin
CREATE FUNCTION app.tenant_allowed(t bigint) RETURNS boolean
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
 SELECT t::text = current_setting('uag.tenant_id',true) AND EXISTS
 (SELECT 1 FROM app.tenant_access WHERE login = SESSION_USER AND tenant_id = t)
$$;
-- +goose StatementEnd
REVOKE ALL ON FUNCTION app.tenant_allowed(bigint) FROM PUBLIC;
GRANT USAGE ON SCHEMA app TO uag_runtime;
GRANT EXECUTE ON FUNCTION app.tenant_allowed(bigint) TO uag_runtime;

`
	var q strings.Builder
	rename := map[string]string{}
	ordered, _ := s.schemaResources()
	for _, r := range ordered {
		table := r.SQL()
		rename["app_entity_"+r.Name] = r.Go()
		cols, values, assign := []string{}, []string{}, []string{}
		fmtSchema := []string{"tenant_id bigint NOT NULL CHECK (tenant_id > 0)", "id bigint NOT NULL CHECK (id BETWEEN 1 AND 9007199254740991)"}
		if s.CRUD() {
			fmtSchema[1] = "id bigint GENERATED BY DEFAULT AS IDENTITY (MAXVALUE 9007199254740991 NO CYCLE) CHECK (id BETWEEN 1 AND 9007199254740991)"
		}
		for _, f := range r.Fields {
			col := f.SQL()
			rename["f_"+f.Name] = f.Go()
			typ := "text"
			var check string
			switch f.Type {
			case "reference":
				typ = "bigint"
				check = fmt.Sprintf(" CHECK (%s BETWEEN 1 AND 9007199254740991)", col)
			case "boolean":
				typ = "boolean"
			case "integer":
				typ = "bigint"
				check = fmt.Sprintf(" CHECK (%s BETWEEN %d AND %d)", col, *f.Minimum, *f.Maximum)
			case "string":
				min := 0
				if f.MinLength != nil {
					min = *f.MinLength
				}
				check = fmt.Sprintf(" CHECK (char_length(%s) BETWEEN %d AND %d)", col, min, *f.MaxLength)
			}
			required := ""
			arg := "sqlc.narg"
			if f.Required {
				required = " NOT NULL"
				arg = "sqlc.arg"
			}
			fmtSchema = append(fmtSchema, col+" "+typ+required+check)
			cols = append(cols, col)
			expr := fmt.Sprintf("%s(f_%s)::%s", arg, f.Name, typ)
			values = append(values, expr)
			if s.Relational() {
				assign = append(assign, fmt.Sprintf("%s = COALESCE(sqlc.narg(f_%s)::%s, %s)", col, f.Name, typ, col))
			} else {
				assign = append(assign, col+" = "+expr)
			}
		}
		fmtSchema = append(fmtSchema, "PRIMARY KEY (tenant_id, id)")
		for _, f := range r.Fields {
			if f.Unique {
				fmtSchema = append(fmtSchema, "UNIQUE (tenant_id, "+f.SQL()+")")
			}
		}
		for _, rel := range s.outgoing(r.Name) {
			target := backendResource{Name: rel.Target}
			col := backendField{Name: rel.Field}.SQL()
			fmtSchema = append(fmtSchema, fmt.Sprintf("CONSTRAINT fk_%s FOREIGN KEY (tenant_id, %s) REFERENCES %s (tenant_id, id) ON DELETE RESTRICT", rel.Field, col, target.SQL()))
		}
		schema += "CREATE TABLE " + table + " (\n  " + strings.Join(fmtSchema, ",\n  ") + "\n);\n" +
			"ALTER TABLE " + table + " ENABLE ROW LEVEL SECURITY;\nALTER TABLE " + table + " FORCE ROW LEVEL SECURITY;\n" +
			"CREATE POLICY tenant_scope ON " + table + " USING (app.tenant_allowed(tenant_id)) WITH CHECK (app.tenant_allowed(tenant_id));\n"
		for _, rel := range s.outgoing(r.Name) {
			schema += fmt.Sprintf("CREATE INDEX ix_%s_%s ON %s (tenant_id, %s);\n", r.Name, rel.Field, table, backendField{Name: rel.Field}.SQL())
		}
		privileges := []string{"SELECT"}
		if r.Has("create") {
			if s.CRUD() {
				privileges = append(privileges, "INSERT (tenant_id, "+strings.Join(cols, ", ")+")")
			} else {
				privileges = append(privileges, "INSERT")
			}
		}
		if r.Has("update") {
			if s.CRUD() {
				privileges = append(privileges, "UPDATE ("+strings.Join(cols, ", ")+")")
			} else {
				privileges = append(privileges, "UPDATE")
			}
		}
		if r.Has("delete") {
			privileges = append(privileges, "DELETE")
		}
		schema += "GRANT " + strings.Join(privileges, ", ") + " ON " + table + " TO uag_runtime;\n\n"
		key := "tenant_id=sqlc.arg(tenant_id)::bigint AND id=sqlc.arg(id)::bigint"
		for _, op := range operations {
			if !r.Has(op) {
				continue
			}
			name := title(op) + r.Go()
			switch op {
			case "list":
				if s.Connected() {
					q.WriteString(connectedQuery(r, s.Generic()))
					continue
				}
				fmt.Fprintf(&q, "-- name: %s :many\nSELECT * FROM %s WHERE tenant_id=sqlc.arg(tenant_id)::bigint AND id>sqlc.arg(after_id)::bigint ORDER BY id LIMIT sqlc.arg(page_size)::int;\n\n", name, table)
			case "get":
				fmt.Fprintf(&q, "-- name: %s :one\nSELECT * FROM %s WHERE %s;\n\n", name, table, key)
			case "create":
				if s.CRUD() {
					fmt.Fprintf(&q, "-- name: %s :one\nINSERT INTO %s (tenant_id,%s) VALUES (sqlc.arg(tenant_id)::bigint,%s) RETURNING *;\n\n", name, table, strings.Join(cols, ","), strings.Join(values, ","))
				} else {
					fmt.Fprintf(&q, "-- name: %s :one\nINSERT INTO %s (tenant_id,id,%s) VALUES (sqlc.arg(tenant_id)::bigint,sqlc.arg(id)::bigint,%s) RETURNING *;\n\n", name, table, strings.Join(cols, ","), strings.Join(values, ","))
				}
			case "update":
				fmt.Fprintf(&q, "-- name: %s :one\nUPDATE %s SET %s WHERE %s RETURNING *;\n\n", name, table, strings.Join(assign, ","), key)
			case "delete":
				fmt.Fprintf(&q, "-- name: %s :execrows\nDELETE FROM %s WHERE %s;\n\n", name, table, key)
			}
		}
	}
	schema += "-- +goose Down\n"
	if s.Relational() {
		slices.Reverse(ordered)
	}
	for _, r := range ordered {
		schema += "DROP TABLE " + r.SQL() + ";\n"
	}
	schema += "DROP FUNCTION app.tenant_allowed(bigint);\nDROP TABLE app.tenant_access;\nDROP SCHEMA app;\n"
	cfg := `version: "2"
sql:
  - engine: postgresql
    schema: migrations
    queries: queries.sql
    gen:
      go:
        package: db
        out: internal/db
        sql_package: pgx/v5
        emit_pointers_for_null_types: true
        emit_empty_slices: true
        emit_exact_table_names: true
        rename:
`
	keys := make([]string, 0, len(rename))
	for k := range rename {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		cfg += fmt.Sprintf("          %s: %q\n", k, rename[k])
	}
	return schema, strings.TrimSpace(q.String()) + "\n", cfg
}

func backendHandlers(s backendSpec) string {
	var b strings.Builder
	for _, r := range s.Resources {
		n := r.Go()
		if r.Has("list") || r.Has("get") || r.Has("create") || r.Has("update") {
			wireID := "row.ID"
			if s.Connected() {
				wireID = "strconv.FormatInt(row.ID, 10)"
			}
			fmt.Fprintf(&b, "\nfunc wire%s(row db.%s) api.%s {\n result:=api.%s{ID:%s}\n", n, n, n, n, wireID)
			for _, f := range r.Fields {
				k := f.Go()
				apiField := title(f.Name)
				if f.Type == "reference" {
					fmt.Fprintf(&b, "result.%s=strconv.FormatInt(row.%s,10)\n", apiField, k)
				} else if f.Required {
					fmt.Fprintf(&b, "result.%s=row.%s\n", apiField, k)
				} else {
					fmt.Fprintf(&b, "if row.%s!=nil {result.%s=api.Opt%s{Value:*row.%s, Set:true}}\n", k, apiField, f.Opt(), k)
				}
			}
			fmt.Fprintln(&b, "return result\n}")
		}
		for _, op := range operations {
			if !r.Has(op) {
				continue
			}
			fn := title(op) + n
			id := "params.ID"
			args := ""
			ret := "(*api." + n + ",error)"
			fail := "nil,err"
			switch op {
			case "list":
				id = "0"
				ret = "([]api." + n + ",error)"
				if s.Connected() {
					ret = "(*api." + n + "Page,error)"
				}
			case "create":
				id = "snapshot.ID"
				if s.CRUD() {
					id = "0"
				}
				args = ",input *api." + n + "Create"
			case "update":
				args = ",input *api." + n + "Update"
			case "delete":
				ret = "error"
				fail = "err"
			}
			if op != "create" {
				args += ",params api." + fn + "Params"
			}
			fmt.Fprintf(&b, "\nfunc (a *applicationAPI) %s(ctx context.Context%s) %s {\n", fn, args, ret)
			if op == "create" || op == "update" {
				fmt.Fprintln(&b, "snapshot := *input")
			}
			parseID := s.Connected() && op == "get" || s.CRUD() && (op == "update" || op == "delete")
			if parseID {
				invalid := "nil,errConnectedInput"
				if op == "delete" {
					invalid = "errConnectedInput"
				}
				fmt.Fprintf(&b, "parsed, err := strconv.ParseInt(params.ID, 10, 64); if err != nil || parsed < 1 || parsed > 9007199254740991 || strconv.FormatInt(parsed,10) != params.ID {return %s}\n", invalid)
				id = "parsed"
			}
			fmt.Fprintf(&b, "request:=Operation{Action:%q, Resource:%q, ID:%s, Collection:%t}\n", r.Operations[op], r.Name, id, op == "list" || s.CRUD() && op == "create")
			if op == "delete" {
				guards := ""
				if incoming := s.incomingSources(r.Name); len(incoming) > 0 {
					for _, source := range incoming {
						guards += fmt.Sprintf(",Operation{Action:%q,Resource:%q,Collection:true}", source+".list", source)
					}
				}
				fmt.Fprintf(&b, `return a.do(ctx,request,nil,func(ctx context.Context,q *db.Queries,tid int64)error{
     changed,e:=q.%s(ctx,db.%sParams{TenantID:tid,ID:request.ID})
     if e==nil&&changed==0{return pgx.ErrNoRows};return e
    }%s)
}
`, fn, fn, guards)
				continue
			}
			if op == "list" {
				if s.Connected() {
					b.WriteString(connectedListHandler(n, fn, r.Searchable(), s.Multi(), r.URL()))
					continue
				}
				fmt.Fprintf(&b, `result:=make([]api.%s,0)
err:=a.do(ctx,request,nil,func(ctx context.Context,q *db.Queries,tid int64)error{
 rows,e:=q.%s(ctx,db.%sParams{TenantID:tid, AfterID:params.After, PageSize:params.Limit})
 if e!=nil{return e}
 for _,row:=range rows{result=append(result,wire%s(row))}
 return nil
})
if err!=nil{return nil,err};return result,nil
}
`, n, fn, fn, n)
				continue
			}
			value := "nil"
			if op == "create" || op == "update" {
				value = "snapshot"
			}
			related := ""
			if (op == "create" || op == "update") && len(s.outgoing(r.Name)) > 0 {
				fmt.Fprintln(&b, "var related []Operation")
				for _, rel := range s.outgoing(r.Name) {
					field := title(rel.Field)
					if op == "create" {
						fmt.Fprintf(&b, "ref%s,refErr%s:=parseReference(snapshot.%s); if refErr%s!=nil{return nil,refErr%s}; related=append(related,Operation{Action:%q, Resource:%q, ID:ref%s})\n", field, field, field, field, field, rel.Target+".get", rel.Target, field)
					} else {
						fmt.Fprintf(&b, "var ref%s *int64; if snapshot.%s.Set{ value,e:=parseReference(snapshot.%s.Value);if e!=nil{return nil,e};ref%s=&value;related=append(related,Operation{Action:%q,Resource:%q,ID:value})}\n", field, field, field, field, rel.Target+".get", rel.Target)
					}
				}
				related = ", related..."
			}
			declare := ":="
			if parseID {
				declare = "="
			}
			fmt.Fprintf(&b, "var result api.%s\nerr%s a.do(ctx,request,%s,func(ctx context.Context,q *db.Queries,tid int64)error{\n", n, declare, value)
			if s.CRUD() && op == "create" {
				fmt.Fprintf(&b, "p:=db.%sParams{TenantID:tid}\n", fn)
			} else {
				fmt.Fprintf(&b, "p:=db.%sParams{TenantID:tid,ID:request.ID}\n", fn)
			}
			if op == "create" || op == "update" {
				for _, f := range r.Fields {
					k := f.Go()
					apiField := title(f.Name)
					if f.Type == "reference" {
						fmt.Fprintf(&b, "p.%s=ref%s\n", k, apiField)
					} else if f.Required && !(s.Relational() && op == "update") {
						fmt.Fprintf(&b, "p.%s=snapshot.%s\n", k, apiField)
					} else {
						fmt.Fprintf(&b, "if snapshot.%s.Set{p.%s=&snapshot.%s.Value}\n", apiField, k, apiField)
					}
				}
			}
			fmt.Fprintf(&b, "row,e:=q.%s(ctx,p);if e!=nil{return e};result=wire%s(row);return nil\n}%s)\nif err!=nil{return %s};return &result,nil\n}\n", fn, n, related, fail)
		}
	}
	return b.String()
}

func renderBackend(p backendPlan) (map[string][]byte, error) {
	open, e := openBackendAPI(p)
	if e != nil {
		return nil, e
	}
	schema, queries, sqlc := backendSQL(p.Application)
	m := map[string][]byte{
		"openapi.json": append(open, '\n'), "sqlc.yaml": []byte(sqlc), "queries.sql": []byte(queries), "migrations/00001_application.sql": []byte(schema),
		"ogen.yaml": []byte("generator:\n  convenient_errors: on\n  features:\n    disable: [ogen/otel]\n"),
	}
	files := map[string]string{"app.go": "app.tmpl", "app_test.go": "app_test.tmpl", "business.go": "business.tmpl",
		"cmd/server/main.go": "server.tmpl", "cmd/server/authority.go": "authority.tmpl", "cmd/migrate/main.go": "migrate.tmpl", "migrations/migrate.go": "migrations.tmpl", "README.md": "readme.tmpl"}
	if p.Application.Relational() {
		files["app_test.go"] = "relationships_test.tmpl"
	}
	if p.Application.CRUD() {
		files["crud.go"] = "crud.tmpl"
	}
	data := struct {
		Module, Name, Handlers    string
		MaxConnections            int32
		BodyLimit                 int
		Observe, Otel, Searchable bool
		Spec                      backendSpec
		Plan                      backendPlan
	}{
		p.Application.Module, p.Application.Name, backendHandlers(p.Application), p.Application.MaxConnections, backendBodyLimit, false, false, p.Application.Generic() && p.Application.Searchable(), p.Application, p}
	for _, id := range p.Capabilities {
		if id == "observe" {
			data.Observe = true
		}
		if id == "otel" {
			data.Otel = true
		}
	}
	if data.Otel {
		files["cmd/server/telemetry.go"] = "telemetry.tmpl"
	}
	for path, src := range files {
		sources := []string{"backend-templates/" + src}
		if src == "relationships_test.tmpl" {
			sources = append(sources, "backend-templates/relationship_phases.tmpl")
		}
		if src == "app_test.tmpl" && p.Application.Generic() {
			sources = append(sources, "backend-templates/generic_cases.tmpl")
			if p.Application.Multi() {
				sources = append(sources, "backend-templates/multi_cases.tmpl")
			}
		}
		tmpl, e := template.New(src).Funcs(template.FuncMap{"testPayload": testPayload, "testSeed": testSeed, "resourceCases": resourceCases, "caseData": backendCaseData, "resourceUpper": resourceUpper, "resourceLower": resourceLower, "quote": strconv.Quote, "relationshipFixtureRows": relationshipFixtureRows}).ParseFS(backendTemplates, sources...)
		if e != nil {
			return nil, e
		}
		var buf bytes.Buffer
		if e = tmpl.Execute(&buf, data); e != nil {
			return nil, e
		}
		m[path] = buf.Bytes()
	}
	lockPrefix := "backend-templates/go"
	if data.Otel {
		lockPrefix = "backend-templates/otel-go"
	}
	lock, e := backendTemplates.ReadFile(lockPrefix + "mod.lock")
	if e != nil {
		return nil, e
	}
	sum, e := backendTemplates.ReadFile(lockPrefix + "sum.lock")
	if e != nil {
		return nil, e
	}
	m["go.mod"] = append([]byte("module "+p.Application.Module+"\n"), lock...)
	m["go.sum"] = sum

	if p.Distribution == publicSimulation || p.Distribution == publicRelease {
		if err := publicLocks(m, p.PrivateModules); err != nil {
			return nil, err
		}
	}
	return m, nil
}

// testPayload derives valid boundary samples from the same declared fields.
func testPayload(r backendResource, id int, variant int) string {
	values := map[string]any{}
	if id > 0 {
		values["id"] = id
	}
	for _, f := range r.Fields {
		vindex := variant
		if f.Unique && id == 1 && variant == 1 {
			vindex = 0
		}
		switch f.Type {
		case "string":
			min := 1
			if f.MinLength != nil && *f.MinLength > min {
				min = *f.MinLength
			}
			values[f.Name] = strings.Repeat(string(rune('a'+vindex)), min)
		case "boolean":
			values[f.Name] = variant%2 == 0
		case "integer":
			v := *f.Minimum + int64(vindex)
			if v > *f.Maximum {
				v = *f.Maximum
			}
			values[f.Name] = v
		case "reference":
			values[f.Name] = "1"
		}
	}
	b, _ := json.Marshal(values)
	return string(b)
}

// testSeed is lab-only SQL compiled from validated field types and identifiers.
// Its caller chooses a valid fixture variant for each row in a tenant.
func testSeed(r backendResource) string {
	cols, vals := []string{"tenant_id", "id"}, []string{"$1", "$2"}
	for _, f := range r.Fields {
		typ := "text"
		switch f.Type {
		case "boolean":
			typ = "boolean"
		case "integer", "reference":
			typ = "bigint"
		}
		cols = append(cols, f.SQL())
		vals = append(vals, fmt.Sprintf("($3::jsonb ->> '%s')::%s", f.Name, typ))
	}
	return fmt.Sprintf("INSERT INTO %s (%s) VALUES (%s)", r.SQL(), strings.Join(cols, ","), strings.Join(vals, ","))
}
func (r backendResource) HasUnique() bool {
	for _, f := range r.Fields {
		if f.Unique {
			return true
		}
	}
	return false
}
func (s backendSpec) HasCreate() bool {
	for _, r := range s.Resources {
		if r.Has("create") {
			return true
		}
	}
	return false
}

func backendCaseData(r backendResource, multi bool) struct {
	Resource backendResource
	Multi    bool
} {
	return struct {
		Resource backendResource
		Multi    bool
	}{r, multi}
}
