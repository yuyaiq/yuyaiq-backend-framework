package main

import (
	"bytes"
	"encoding/json"
	"os"
	"reflect"
	"slices"
	"strings"
	"testing"
)

func TestRelationalDeclarations(t *testing.T) {
	for _, tc := range []struct {
		n                        string
		resources, relationships int
	}{
		{"inventory", 3, 2}, {"scheduling", 2, 1}, {"boundary", 8, 7},
	} {
		t.Run(tc.n, func(t *testing.T) {
			r, s := multiInput(t, "relational-"+tc.n)
			if !s.Relational() || !s.Multi() || len(s.Resources) != tc.resources || len(s.Relationships) != tc.relationships {
				t.Fatal("wrong contract")
			}
			order, ok := s.schemaResources()
			if !ok || len(order) != len(s.Resources) {
				t.Fatal("invalid topology")
			}
			pos := map[string]int{}
			for i, resource := range order {
				pos[resource.Name] = i
			}
			for _, rel := range s.Relationships {
				if pos[rel.Target] >= pos[rel.Source] {
					t.Fatal("parent emitted after child")
				}
			}
			sql, queries, _ := backendSQL(s)
			up, down, ok := strings.Cut(sql, "-- +goose Down")
			if !ok {
				t.Fatal("missing rollback")
			}
			for _, rel := range s.Relationships {
				src, tgt := backendResource{Name: rel.Source}, backendResource{Name: rel.Target}
				if strings.Index(up, "CREATE TABLE "+src.SQL()) < strings.Index(up, "CREATE TABLE "+tgt.SQL()) ||
					strings.Index(down, "DROP TABLE "+src.SQL()) > strings.Index(down, "DROP TABLE "+tgt.SQL()) {
					t.Fatal("invalid migration order")
				}
			}
			if !strings.Contains(sql, "ON DELETE RESTRICT") || !strings.Contains(queries, "COALESCE(sqlc.narg") || !strings.Contains(sql, "FORCE ROW LEVEL SECURITY") {
				t.Fatal("persistence contract missing")
			}
			if len(r.BackendContracts) != 1 || r.BackendContracts[0].ID != relationalResourceContract || r.BackendContracts[0].Relationships != [2]int{1, maxRelationships} ||
				r.BackendContracts[0].RelationshipsPerSource != maxRelationshipsPerResource {
				t.Fatal("catalog does not describe validator")
			}
			input, err := os.ReadFile("backend-fixtures/relational-" + tc.n + ".json")
			if err != nil {
				t.Fatal(err)
			}
			normalized, _, err := readBackend(r, bytes.NewReader(input))
			if err != nil || !reflect.DeepEqual(normalized, s) {
				t.Fatal("nondeterministic normalization")
			}
		})
	}
}

func TestRelationalRejectsInvalidGraph(t *testing.T) {
	tests := []struct {
		name   string
		mutate func(*backendSpec)
	}{
		{"one-resource", func(s *backendSpec) { s.Resources = s.Resources[:1] }},
		{"nine-resources", func(s *backendSpec) {
			for len(s.Resources) < 9 {
				s.Resources = append(s.Resources, s.Resources[0])
			}
		}},
		{"unknown-target", func(s *backendSpec) { s.Relationships[0].Target = "missing" }},
		{"unknown-source", func(s *backendSpec) { s.Relationships[0].Source = "missing" }},
		{"unknown-field", func(s *backendSpec) { s.Relationships[0].Field = "missing" }},
		{"non-reference-field", func(s *backendSpec) { s.Relationships[0].Field = "title" }},
		{"duplicate-reference", func(s *backendSpec) { s.Relationships = append(s.Relationships, s.Relationships[0]) }},
		{"unsupported-cardinality", func(s *backendSpec) { s.Relationships[0].Cardinality = "many-to-many" }},
		{"optional-edge", func(s *backendSpec) { s.Relationships[0].Required = false }},
		{"optional-field", func(s *backendSpec) { s.Resources[0].Fields[2].Required = false }},
		{"unsupported-delete", func(s *backendSpec) { s.Relationships[0].OnDelete = "cascade" }},
		{"self-reference", func(s *backendSpec) { s.Relationships[0].Target = s.Relationships[0].Source }},
		{"cycle", func(s *backendSpec) {
			s.Resources[1].Fields = append(s.Resources[1].Fields, backendField{Name: "productref", Type: "reference", Required: true})
			s.Relationships = append(s.Relationships, backendRelationship{"category", "productref", "product", "many-to-one", true, "restrict"})
		}},
		{"field-collision", func(s *backendSpec) { s.Resources[0].Fields = append(s.Resources[0].Fields, s.Resources[0].Fields[2]) }},
		{"type-collision", func(s *backendSpec) {
			s.Resources[2] = withResourceName(s.Resources[2], "productpage")
			s.Relationships[1].Target = "productpage"
		}},
		{"missing-relationship", func(s *backendSpec) { s.Relationships = s.Relationships[:1] }},
		{"empty-relationship-list", func(s *backendSpec) { s.Relationships = nil }},
		{"relationship-limit", func(s *backendSpec) {
			for len(s.Relationships) < 17 {
				s.Relationships = append(s.Relationships, s.Relationships[0])
			}
		}},
		{"outbound-limit", func(s *backendSpec) {
			for _, field := range []string{"extraa", "extrab", "extrac"} {
				s.Relationships = append(s.Relationships, backendRelationship{"product", field, "category", "many-to-one", true, "restrict"})
				s.Resources[0].Fields = append(s.Resources[0].Fields, backendField{Name: field, Type: "reference", Required: true})
			}
		}},
		{"relationships-on-historical", func(s *backendSpec) { s.Contract = multiResourceContract }},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			r, s := multiInput(t, "relational-inventory")
			tc.mutate(&s)
			if _, _, err := readBackend(r, bytes.NewReader(multiEncode(t, s))); err == nil {
				t.Fatal("invalid declaration accepted")
			}
		})
	}
	t.Run("explicit-null-on-historical", func(t *testing.T) {
		r, s := multiInput(t, "multi-inventory")
		raw := multiEncode(t, s)
		raw = append([]byte(`{"relationships":null,`), raw[1:]...)
		if _, _, err := readBackend(r, bytes.NewReader(raw)); err == nil {
			t.Fatal("historical contract accepted new member")
		}
	})
}

func TestRelationalMaximumContract(t *testing.T) {
	t.Run("valid-eight-sixteen-four", func(t *testing.T) {
		_, s := multiInput(t, "relational-max")
		maxOut := 0
		for _, r := range s.Resources {
			maxOut = max(maxOut, len(s.outgoing(r.Name)))
		}
		if len(s.Resources) != 8 || len(s.Relationships) != 16 || maxOut != 4 {
			t.Fatal("fixture is not exactly at the positive contract limits")
		}
	})
	add := func(s *backendSpec, source, field, target string) {
		for i := range s.Resources {
			if s.Resources[i].Name == source {
				s.Resources[i].Fields = append(s.Resources[i].Fields, backendField{Name: field, Type: "reference", Required: true})
			}
		}
		s.Relationships = append(s.Relationships, backendRelationship{source, field, target, "many-to-one", true, "restrict"})
	}
	remove := func(s *backendSpec, source, field string) {
		s.Relationships = slices.DeleteFunc(s.Relationships, func(r backendRelationship) bool {
			return r.Source == source && r.Field == field
		})
		for i := range s.Resources {
			if s.Resources[i].Name == source {
				s.Resources[i].Fields = slices.DeleteFunc(s.Resources[i].Fields, func(f backendField) bool { return f.Name == field })
			}
		}
	}
	for _, tc := range []struct {
		name, source, target, field, diagnostic string
		removeFirst                             bool
	}{
		{"seventeen-only", "role", "office", "officeref", "relationships requires 1 to 16 entries", false},
		{"five-outgoing-only", "desk", "team", "teamref", "relationship source exceeds 4 references", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r, s := multiInput(t, "relational-max")
			if tc.removeFirst {
				remove(&s, "role", "zoneref")
				if _, _, err := readBackend(r, bytes.NewReader(multiEncode(t, s))); err != nil {
					t.Fatalf("positive control: %v", err)
				}
			}
			add(&s, tc.source, tc.field, tc.target)
			if _, ok := s.schemaResources(); !ok {
				t.Fatal("limit probe accidentally introduced a cycle")
			}
			_, _, err := readBackend(r, bytes.NewReader(multiEncode(t, s)))
			if err == nil || !strings.Contains(err.Error(), tc.diagnostic) {
				t.Fatalf("expected isolated limit diagnostic %q, got %v", tc.diagnostic, err)
			}
			// Make space without removing the new edge, then validate the entire
			// declaration to prove that edge and its reference field are legal.
			if tc.removeFirst {
				remove(&s, "desk", "zoneref")
			} else {
				remove(&s, "role", "zoneref")
			}
			if _, _, err := readBackend(r, bytes.NewReader(multiEncode(t, s))); err != nil {
				t.Fatalf("valid with one slot freed: %v", err)
			}
		})
	}
}

func TestRelationalUniqueFixtureDomains(t *testing.T) {
	for _, tc := range []struct {
		name, domain string
		n            int
	}{
		{"relational-scheduling", "no-unique", 10},
		{"relational-unique-wide", "wide", 10},
		{"relational-unique-bounded", "bounded", 2},
		{"relational-unique-singleton", "singleton", 1},
	} {
		t.Run(tc.domain, func(t *testing.T) {
			_, s := multiInput(t, tc.name)
			for _, row := range relationshipFixtureRows(s) {
				if row.Domain != tc.domain || len(row.Payloads) != tc.n {
					t.Fatalf("wrong %s plan: %s %d", row.Resource.Name, row.Domain, len(row.Payloads))
				}
				for _, f := range row.Resource.Fields {
					if !f.Unique {
						continue
					}
					seen := map[string]bool{}
					for _, body := range row.Payloads {
						var value map[string]json.RawMessage
						if err := json.Unmarshal([]byte(body), &value); err != nil {
							t.Fatal(err)
						}
						raw := string(value[f.Name])
						if raw == "" || seen[raw] {
							t.Fatal("unique fixture repeated or omitted a field")
						}
						seen[raw] = true
					}
				}
			}
		})
	}
}
