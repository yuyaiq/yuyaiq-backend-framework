package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"testing"

	"github.com/yuyaiq/yuyaiq-backend-framework/tools/openapicheck"
)

// Fixture is a previously generated artifact. Replication scales only the
// independent checker input for comparable 1/20/100-path measurements.
func BenchmarkIndependentContractValidation(b *testing.B) {
	file := os.Getenv("YBF_OPENAPI_BENCHMARK_CONTRACT")
	if file == "" {
		b.Skip("set the generated BASIC contract")
	}
	data, err := os.ReadFile(file)
	if err != nil {
		b.Fatal("benchmark contract unreadable")
	}
	var doc map[string]json.RawMessage
	if json.Unmarshal(data, &doc) != nil {
		b.Fatal("benchmark document invalid")
	}
	var paths map[string]map[string]json.RawMessage
	if json.Unmarshal(doc["paths"], &paths) != nil {
		b.Fatal("benchmark paths invalid")
	}
	source := paths["/v1/echo/{id}"]["post"]
	var op map[string]json.RawMessage
	if json.Unmarshal(source, &op) != nil {
		b.Fatal("benchmark operation invalid")
	}
	for _, size := range []int{1, 20, 100} {
		b.Run(fmt.Sprint(size), func(b *testing.B) {
			scaled := make(map[string]map[string]json.RawMessage, size)
			for i := 0; i < size; i++ {
				op["operationId"] = json.RawMessage(fmt.Sprintf(`"echo.repeat%d"`, i))
				encoded, err := json.Marshal(op)
				if err != nil {
					b.Fatal(err)
				}
				scaled[fmt.Sprintf("/v1/echo%d/{id}", i)] = map[string]json.RawMessage{"post": encoded}
			}
			scaledDoc := make(map[string]json.RawMessage, len(doc))
			for k, v := range doc {
				scaledDoc[k] = v
			}
			scaledDoc["paths"], err = json.Marshal(scaled)
			if err != nil {
				b.Fatal(err)
			}
			input, err := json.Marshal(scaledDoc)
			if err != nil {
				b.Fatal(err)
			}
			b.ReportAllocs()
			b.SetBytes(int64(len(input)))
			for b.Loop() {
				if _, err := openapicheck.Load(b.Context(), bytes.NewReader(input)); err != nil {
					b.Fatal(err)
				}
			}
			b.ReportMetric(float64(len(input)), "document-B")
		})
	}
}
