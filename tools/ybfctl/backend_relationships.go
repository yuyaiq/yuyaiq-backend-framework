package main

import (
	"cmp"
	"errors"
	"fmt"
	"slices"
)

const relationalResourceContract = "relational-resource-crud/1"
const maxRelationships = 16
const maxRelationshipsPerResource = 4

type backendRelationship struct {
	Source      string `json:"source"`
	Field       string `json:"field"`
	Target      string `json:"target"`
	Cardinality string `json:"cardinality"`
	Required    bool   `json:"required"`
	OnDelete    string `json:"onDelete"`
}

func (s backendSpec) Relational() bool { return s.Contract == relationalResourceContract }

func (s backendSpec) orderedRelationships() []backendRelationship {
	rr := slices.Clone(s.Relationships)
	slices.SortFunc(rr, func(a, b backendRelationship) int {
		return cmp.Or(cmp.Compare(a.Source, b.Source), cmp.Compare(a.Field, b.Field))
	})
	return rr
}

func (s backendSpec) outgoing(name string) []backendRelationship {
	var result []backendRelationship
	for _, rel := range s.orderedRelationships() {
		if rel.Source == name {
			result = append(result, rel)
		}
	}
	return result
}

func (s backendSpec) incomingSources(name string) []string {
	var result []string
	for _, rel := range s.orderedRelationships() {
		if rel.Target == name && !slices.Contains(result, rel.Source) {
			result = append(result, rel.Source)
		}
	}
	return result
}

func (s backendSpec) referenceTarget(source, field string) string {
	for _, rel := range s.Relationships {
		if rel.Source == source && rel.Field == field {
			return rel.Target
		}
	}
	return ""
}

// schemaResources is a stable topological order: first eligible resource in declaration order.
func (s backendSpec) schemaResources() ([]backendResource, bool) {
	if !s.Relational() {
		return slices.Clone(s.Resources), true
	}
	result := make([]backendResource, 0, len(s.Resources))
	written := map[string]bool{}
	for len(result) < len(s.Resources) {
		found := false
		for _, r := range s.Resources {
			if written[r.Name] {
				continue
			}
			if slices.ContainsFunc(s.Relationships, func(rel backendRelationship) bool { return rel.Source == r.Name && !written[rel.Target] }) {
				continue
			}
			result = append(result, r)
			written[r.Name], found = true, true
			break
		}
		if !found {
			return nil, false
		}
	}
	return result, true
}

func validateRelationships(s backendSpec) error {
	if len(s.Relationships) < 1 || len(s.Relationships) > maxRelationships {
		return fmt.Errorf("relationships requires 1 to %d entries", maxRelationships)
	}
	fields := map[string]map[string]bool{}
	for _, r := range s.Resources {
		fields[r.Name] = map[string]bool{}
		for _, f := range r.Fields {
			if f.Type == "reference" {
				fields[r.Name][f.Name] = true
			}
		}
	}
	counts := map[string]int{}
	for i, rel := range s.Relationships {
		if rel.Cardinality != "many-to-one" || !rel.Required || rel.OnDelete != "restrict" {
			return fmt.Errorf("relationship %d requires many-to-one, required:true and onDelete:restrict", i)
		}
		if _, ok := fields[rel.Target]; !ok || rel.Source == rel.Target {
			return fmt.Errorf("relationship %d has an unknown target or self reference", i)
		}
		if !fields[rel.Source][rel.Field] {
			return fmt.Errorf("relationship %d has an invalid or duplicate reference field", i)
		}
		delete(fields[rel.Source], rel.Field)
		counts[rel.Source]++
		if counts[rel.Source] > maxRelationshipsPerResource {
			return fmt.Errorf("relationship source exceeds %d references", maxRelationshipsPerResource)
		}
	}
	for _, remaining := range fields {
		if len(remaining) != 0 {
			return errors.New("every reference field must appear in exactly one relationship")
		}
	}
	if _, ok := s.schemaResources(); !ok {
		return errors.New("relationship graph contains a cycle")
	}
	return nil
}

type backendContractInfo struct {
	ID                     string   `json:"id"`
	GeneratorSchema        string   `json:"generatorSchema"`
	Resources              [2]int   `json:"resources"`
	Relationships          [2]int   `json:"relationships"`
	RelationshipsPerSource int      `json:"relationshipsPerSource"`
	FieldType              string   `json:"fieldType"`
	Cardinality            string   `json:"cardinality"`
	Required               bool     `json:"required"`
	OnDelete               string   `json:"onDelete"`
	Authorization          []string `json:"authorization"`
	References             []string `json:"references"`
}

// Test fixtures are derived from validated declarations; runtime uses ogen and sqlc typed values.
type relationshipFixtureRow struct {
	Resource backendResource
	Payloads []string
	Domain   string
	SQL      string
	Outgoing []backendRelationship
	Incoming []string
}

func relationshipFixtureRows(s backendSpec) []relationshipFixtureRow {
	ordered, _ := s.schemaResources()
	rows := make([]relationshipFixtureRow, 0, len(ordered))
	for _, r := range ordered {
		// Bound the test workload, not the declared domain. Each independently
		// unique field must have a distinct value in every coexisting sample.
		const samples = 10
		n, domain := samples, "no-unique"
		if r.HasUnique() {
			domain = "wide"
		}
		for _, field := range r.Fields {
			if !field.Unique || field.Type != "integer" {
				continue // even a one-character string has at least ten valid samples
			}
			span := *field.Maximum - *field.Minimum + 1
			if span < int64(n) {
				n = int(span)
			}
		}
		if n == 1 {
			domain = "singleton"
		} else if n < samples {
			domain = "bounded"
		}
		payloads := make([]string, n)
		for i := range payloads {
			payloads[i] = testPayload(r, 0, i)
		}
		rows = append(rows, relationshipFixtureRow{r, payloads, domain, testSeed(r), s.outgoing(r.Name), s.incomingSources(r.Name)})
	}
	return rows
}
