package main

import (
	"runtime/debug"
	"testing"
)

func TestPublicSQLCSecurityIdentity(t *testing.T) {
	for _, tc := range []struct {
		name, tool, goVersion, net, grpc, cel string
		replace                               bool
		want                                  bool
	}{
		{"approved", "sqlc", "go1.27.5", "v0.64.0", "v1.83.2", "v0.30.0", false, true},
		{"oldGrpc", "sqlc", "go1.27.5", "v0.64.0", "v1.83.1", "v0.30.0", false, false},
		{"oldCel", "sqlc", "go1.27.5", "v0.64.0", "v1.83.2", "v0.28.0", false, false},
		{"missingGrpc", "sqlc", "go1.27.5", "v0.64.0", "", "v0.30.0", false, false},
		{"replacedGrpc", "sqlc", "go1.27.5", "v0.64.0", "v1.83.2", "v0.30.0", true, false},
		{"oldNet", "sqlc", "go1.27.5", "v0.63.0", "v1.83.2", "v0.30.0", false, false},
		{"oldGo", "sqlc", "go1.27.4", "v0.64.0", "v1.83.2", "v0.30.0", false, false},
		{"ogenUnaffected", "ogen", "go1.27.5", "v0.64.0", "", "", false, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			i := &debug.BuildInfo{GoVersion: tc.goVersion, Deps: []*debug.Module{{Path: "golang.org/x/net", Version: tc.net}, {Path: "github.com/google/cel-go", Version: tc.cel}}}
			if tc.grpc != "" {
				m := &debug.Module{Path: "google.golang.org/grpc", Version: tc.grpc}
				if tc.replace {
					m.Replace = &debug.Module{Path: "example.invalid/grpc", Version: tc.grpc}
				}
				i.Deps = append(i.Deps, m)
			}
			if got := publicGeneratorSecurityIdentity(i, tc.tool); got != tc.want {
				t.Fatalf("identity=%v; want %v", got, tc.want)
			}
		})
	}
}
