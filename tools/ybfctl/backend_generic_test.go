package main

import (
	"bytes"
	"encoding/json"
	"os"
	"testing"
)

func TestGenericResourceContract(t *testing.T) {
	var r registry
	if e := decode(bytes.NewReader(catalog), &r); e != nil {
		t.Fatal(e)
	}
	for _, name := range []string{"product", "supplier", "fixed"} {
		data, e := os.ReadFile("backend-fixtures/" + name + "-resource.json")
		if e != nil {
			t.Fatal(e)
		}
		s, p, e := readBackend(r, bytes.NewReader(data))
		if e != nil {
			t.Fatal(e)
		}
		files, e := renderBackend(makeBackendPlan(s, p))
		if e != nil {
			t.Fatal(e)
		}
		var api struct {
			Info  map[string]any
			Paths map[string]map[string]any
		}
		if e = json.Unmarshal(files["openapi.json"], &api); e != nil {
			t.Fatal(e)
		}
		if api.Info["x-yuyaiq-contract"] != genericResourceContract || len(api.Paths["/"+name]) != 2 || len(api.Paths["/"+name+"/{id}"]) != 3 || api.Paths["/"+name+"/{id}"]["patch"] == nil {
			t.Fatal("unexpected OpenAPI resource contract")
		}
		if !bytes.Contains(files["app_test.go"], []byte("connected-resource")) || !bytes.Contains(files["app_test.go"], []byte("unknown-property")) {
			t.Fatal("missing executable generated cases")
		}
		for _, tc := range []struct {
			name   string
			change func(*backendSpec)
		}{
			{"optional field", func(s *backendSpec) {
				s.Resources[0].Fields[0].Required = false
				s.Resources[0].Fields[0].Unique = false
			}},
			{"missing operation", func(s *backendSpec) { delete(s.Resources[0].Operations, "delete") }},
			{"wrong authority", func(s *backendSpec) { s.Resources[0].Operations["delete"] = "other.delete" }},
			{"warehouse", func(s *backendSpec) { s.Resources[0].Name = "warehouse" }},
			{"multiple resources", func(s *backendSpec) {
				s.Resources = append(s.Resources, backendResource{Name: "other", Fields: s.Resources[0].Fields, Operations: map[string]string{"get": "other.get"}})
			}},
			{"unknown version", func(s *backendSpec) { s.Contract = "resource-crud/2" }},
			{"unsupported type", func(s *backendSpec) { s.Resources[0].Fields[0].Type = "decimal" }},
		} {
			t.Run(name+"/"+tc.name, func(t *testing.T) {
				var invalid backendSpec
				if err := json.Unmarshal(data, &invalid); err != nil {
					t.Fatal(err)
				}
				tc.change(&invalid)
				payload, err := json.Marshal(invalid)
				if err != nil {
					t.Fatal(err)
				}
				if _, _, err = readBackend(r, bytes.NewReader(payload)); err == nil {
					t.Fatal("unsupported declaration accepted")
				}
			})
		}
	}
}
