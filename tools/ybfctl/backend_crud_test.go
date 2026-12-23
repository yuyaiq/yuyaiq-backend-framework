package main

import (
	"bytes"
	"encoding/json"
	"os"
	"reflect"
	"strings"
	"testing"
)

func TestWarehouseCRUDContract(t *testing.T) {
	fixture, err := os.ReadFile("backend-fixtures/warehouse-crud.json")
	if err != nil {
		t.Fatal(err)
	}
	var reg registry
	if err := decode(bytes.NewReader(catalog), &reg); err != nil {
		t.Fatal(err)
	}
	input, composition, err := readBackend(reg, bytes.NewReader(fixture))
	if err != nil {
		t.Fatal(err)
	}
	if !input.CRUD() || !input.Connected() {
		t.Fatal("explicit Warehouse CRUD contract was not selected")
	}
	plan := makeBackendPlan(input, composition)
	raw, err := openBackendAPI(plan)
	if err != nil {
		t.Fatal(err)
	}
	var api struct {
		Info  map[string]any
		Paths map[string]map[string]struct {
			Action    string `json:"x-ybf-authorization-action"`
			Responses map[string]json.RawMessage
		}
		Components struct {
			Schemas map[string]struct {
				Properties           map[string]json.RawMessage
				Required             []string
				AdditionalProperties *bool
			}
		}
	}
	if err := json.Unmarshal(raw, &api); err != nil {
		t.Fatal(err)
	}
	if api.Info["x-yuyaiq-contract"] != connectedCRUDContract {
		t.Fatal("OpenAPI does not identify the contract")
	}
	for _, c := range []struct{ path, method, action, status string }{
		{"/warehouse", "get", "warehouse.list", "200"},
		{"/warehouse", "post", "warehouse.create", "201"},
		{"/warehouse/{id}", "get", "warehouse.get", "200"},
		{"/warehouse/{id}", "patch", "warehouse.update", "200"},
		{"/warehouse/{id}", "delete", "warehouse.delete", "204"},
	} {
		op := api.Paths[c.path][c.method]
		if op.Action != c.action || op.Responses[c.status] == nil {
			t.Fatalf("%s %s missing authority or success status", c.method, c.path)
		}
	}
	if len(api.Paths["/warehouse"]) != 2 || len(api.Paths["/warehouse/{id}"]) != 3 {
		t.Fatal("unexpected methods in Warehouse CRUD profile")
	}
	for _, name := range []string{"ResourceWarehouseCreate", "ResourceWarehouseUpdate"} {
		dto := api.Components.Schemas[name]
		if dto.AdditionalProperties == nil || *dto.AdditionalProperties || len(dto.Properties) != 4 ||
			!reflect.DeepEqual(dto.Required, []string{"code", "description", "capacity", "enabled"}) || dto.Properties["id"] != nil || dto.Properties["tenant_id"] != nil {
			t.Fatalf("%s does not describe exactly the required business fields", name)
		}
	}
	for _, m := range []struct {
		name   string
		change func(*backendSpec)
	}{
		{"read-profile-with-writes", func(s *backendSpec) { s.Contract = connectedContract }},
		{"unknown-profile", func(s *backendSpec) { s.Contract = "warehouse-crud/2" }},
		{"missing-mutation", func(s *backendSpec) { delete(s.Resources[0].Operations, "delete") }},
		{"foreign-action", func(s *backendSpec) { s.Resources[0].Operations["create"] = "supplier.create" }},
		{"unique-field", func(s *backendSpec) { s.Resources[0].Fields[0].Unique = true }},
	} {
		t.Run(m.name, func(t *testing.T) {
			var spec backendSpec
			if err := json.Unmarshal(fixture, &spec); err != nil {
				t.Fatal(err)
			}
			m.change(&spec)
			b, err := json.Marshal(spec)
			if err != nil {
				t.Fatal(err)
			}
			if _, _, err := readBackend(reg, bytes.NewReader(b)); err == nil {
				t.Fatal("incompatible declaration was accepted")
			}
		})
	}
	// The previous opt-in remains read-only, even with otherwise identical fields.
	input.Contract = connectedContract
	for _, op := range []string{"create", "update", "delete"} {
		delete(input.Resources[0].Operations, op)
	}
	spec, err := json.Marshal(input)
	if err != nil {
		t.Fatal(err)
	}
	read, p, err := readBackend(reg, bytes.NewReader(spec))
	if err != nil {
		t.Fatal(err)
	}
	old, err := openBackendAPI(makeBackendPlan(read, p))
	if err != nil {
		t.Fatal(err)
	}
	var history struct {
		Paths map[string]map[string]json.RawMessage
	}
	if err := json.Unmarshal(old, &history); err != nil {
		t.Fatal(err)
	}
	for _, ops := range history.Paths {
		if len(ops) != 1 || ops["get"] == nil {
			t.Fatal("read-only profile gained mutation methods")
		}
	}
	schema, queries, _ := backendSQL(read)
	if strings.Contains(schema, " AS IDENTITY") || strings.Contains(queries, "INSERT INTO") || strings.Contains(queries, "UPDATE ") {
		t.Fatal("read-only SQL gained a CRUD mechanism")
	}
}
