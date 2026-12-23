package baox

import (
	"bytes"
	"context"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestOpenBaoDatabaseLab(t *testing.T) {
	pg, consumer := os.Getenv("YBF_TEST_PG_BIN_DIR"), os.Getenv("YBF_TEST_DYNAMIC_CONSUMER")
	if pg == "" || consumer == "" {
		t.Skip("run scripts/ybf-004a/verify.sh with disposable server binaries")
	}
	started := time.Now()
	l, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal("could not allocate PostgreSQL loopback")
	}
	_, port, _ := net.SplitHostPort(l.Addr().String())
	l.Close()
	dir := t.TempDir()
	db := filepath.Join(dir, "pg")
	pgCA, pgTLS := labTLS(t, dir)
	defer pgTLS.CloseIdleConnections()
	command := func(program string, args []string, input string) {
		t.Helper()
		ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
		defer cancel()
		cmd := exec.CommandContext(ctx, filepath.Join(pg, program), args...)
		cmd.Stdin = strings.NewReader(input)
		// Keep raw administrative output, SQL and secrets outside evidence.
		if err := cmd.Run(); err != nil {
			t.Fatalf("isolated PostgreSQL %s failed: %v", program, err)
		}
	}
	command("initdb", []string{"-D", db, "--encoding=UTF8", "--no-locale", "--auth-local=reject", "--auth-host=scram-sha-256", "-U", "lab_admin", "--pwfile=" + labFile(t, dir, "bootstrap", fixtureMarker(t))}, "")
	hba := "host postgres lab_admin 127.0.0.1/32 trust\nhost postgres all 127.0.0.1/32 scram-sha-256\n"
	if err := os.WriteFile(filepath.Join(db, "pg_hba.conf"), []byte(hba), 0600); err != nil {
		t.Fatal("lab HBA unavailable")
	}
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		defer cancel()
		cmd := exec.CommandContext(ctx, filepath.Join(pg, "pg_ctl"), "-D", db, "-m", "fast", "-w", "stop")
		if err := cmd.Run(); err != nil {
			t.Error("disposable PostgreSQL did not stop")
		}
	})
	command("pg_ctl", []string{"-D", db, "-l", filepath.Join(dir, "pg.log"), "-o", "-h 127.0.0.1 -p " + port + " -c unix_socket_directories= -c io_method=sync -c log_min_error_statement=panic -c ssl=on -c ssl_cert_file=" + filepath.Join(dir, "srv.pem") + " -c ssl_key_file=" + filepath.Join(dir, "srv.key"), "-w", "start"}, "")
	dbPassword, filePassword, nextPassword := fixtureMarker(t), " "+fixtureMarker(t)+"\n", " "+fixtureMarker(t)+"\n"
	command("psql", []string{"--no-psqlrc", "-v", "ON_ERROR_STOP=1", "-h", "127.0.0.1", "-p", port, "-U", "lab_admin", "-d", "postgres"}, `
CREATE ROLE engine LOGIN SUPERUSER PASSWORD '`+dbPassword+`';
CREATE ROLE file_login LOGIN PASSWORD '`+filePassword+`';
CREATE ROLE business_base NOLOGIN;
CREATE ROLE audit_base NOLOGIN;
CREATE TABLE business_data(id int PRIMARY KEY);
CREATE TABLE audit_data(id int PRIMARY KEY);
CREATE TABLE tenant_data(tenant_id bigint PRIMARY KEY);
INSERT INTO tenant_data VALUES (1),(2);
ALTER TABLE tenant_data ENABLE ROW LEVEL SECURITY;
CREATE POLICY tenant_read ON tenant_data FOR SELECT TO file_login
 USING (tenant_id = nullif(current_setting('app.tenant_id',true),'')::bigint);
GRANT SELECT ON tenant_data TO file_login;
GRANT SELECT, INSERT, UPDATE, DELETE ON business_data TO business_base;
GRANT INSERT ON audit_data TO audit_base;
`)
	lab := newBaoLab(t, nil)
	lab.admin(t, "sys/mounts/database", lab.root, map[string]any{"type": "database"}, nil)
	lab.admin(t, "database/config/ephemeral", lab.root, map[string]any{
		"plugin_name": "postgresql-database-plugin", "allowed_roles": []string{"business", "audit", "lifecycle"},
		"connection_url": "postgresql://{{username}}:{{password}}@127.0.0.1:" + port + "/postgres?sslmode=disable",
		"username":       "engine", "password": dbPassword, "verify_connection": true,
	}, nil)
	for _, tc := range []struct{ role, grants, ttl, max string }{
		{"business", "business_base", "20s", "45s"},
		{"audit", "audit_base", "20s", "45s"},
		{"lifecycle", "business_base", "3s", "7s"},
	} {
		lab.admin(t, "database/roles/"+tc.role, lab.root, map[string]any{
			"db_name": "ephemeral", "default_ttl": tc.ttl, "max_ttl": tc.max,
			"creation_statements": []string{`CREATE ROLE "{{name}}" WITH LOGIN PASSWORD '{{password}}' VALID UNTIL '{{expiration}}'; GRANT ` + tc.grants + ` TO "{{name}}";`},
		}, nil)
	}
	lab.admin(t, "sys/policies/acl/lab-read", lab.root, map[string]any{"policy": `
path "database/creds/business" { capabilities = ["read"] }
path "database/creds/audit" { capabilities = ["read"] }
path "database/creds/lifecycle" { capabilities = ["read"] }
path "sys/leases/renew" { capabilities = ["update"] }
path "auth/token/renew-self" { capabilities = ["update"] }
`}, nil)

	t.Run("real-lease-lifecycle", func(t *testing.T) {
		cfg := lab.config()
		// Count nothing from the payload; the measured boundaries are real
		// network calls operating on a real Database Secrets Engine.
		c := newLabClient(t, cfg, lab.role(t, "lease-lifecycle", "50s", "service"))
		s, err := c.NewDatabaseSource(t.Context(), DatabaseConfig{Mount: "database", Role: "lifecycle"})
		if err != nil {
			t.Fatal(err)
		}
		defer s.Close()
		start := time.Now()
		user, pass, generation, err := s.Credentials(t.Context())
		if err != nil || len(pass) == 0 || generation == 0 {
			t.Fatal("real initial issuance failed")
		}
		t.Logf("METRIC initial_issuance_us=%d", time.Since(start).Microseconds())
		verifyLogin := func(user string, pass []byte, wantSuccess bool) {
			t.Helper()
			ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
			defer cancel()
			cmd := exec.CommandContext(ctx, filepath.Join(pg, "psql"), "--no-psqlrc", "-At", "-h", "127.0.0.1", "-p", port, "-U", user, "-d", "postgres", "-c", "select current_user")
			cmd.Env = append(os.Environ(), "PGPASSWORD="+string(pass), "PGSSLMODE=disable")
			out, err := cmd.Output()
			if wantSuccess && (err != nil || strings.TrimSpace(string(out)) != user) || !wantSuccess && err == nil {
				t.Fatal("real PostgreSQL observed incorrect lease login state")
			}
		}
		verifyLogin(user, pass, true)
		t.Cleanup(func() { clear(pass) })
		s.mu.Lock()
		issued := s.lease
		s.mu.Unlock()
		start = time.Now()
		for range 500 {
			if g, err := s.Current(t.Context()); err != nil || g != generation {
				t.Fatal("valid lease not reused")
			}
		}
		t.Logf("METRIC valid_lease_reuse_ns_per_call=%d", time.Since(start).Nanoseconds()/500)
		waitForLabTime(t, issued.renewAt)
		start = time.Now()
		if g, err := s.Current(t.Context()); err != nil || g != generation {
			t.Fatal("real renewal did not preserve lease identity")
		}
		t.Logf("METRIC renew_lease_us=%d", time.Since(start).Microseconds())
		s.mu.Lock()
		renewed := s.lease
		s.mu.Unlock()
		if !renewed.expires.After(issued.expires) || issued.id != renewed.id {
			t.Fatal("real lease renewal not confirmed")
		}
		// Let OpenBao actually expire the renewed lease without a further request.
		waitForLabTime(t, renewed.expires.Add(150*time.Millisecond))
		verifyLogin(user, pass, false)
		if s.Valid(generation) {
			t.Fatal("expired lease still in use")
		}
		start = time.Now()
		newUser, newPass, newGen, err := s.Credentials(t.Context())
		if err != nil || newUser == user || newGen <= generation {
			t.Fatal("expiry did not reissue")
		}
		defer clear(newPass)
		t.Logf("METRIC expiry_reissuance_us=%d", time.Since(start).Microseconds())
		verifyLogin(newUser, newPass, true)
		s.mu.Lock()
		revoked := s.lease
		s.mu.Unlock()
		// Only the fixture's administrative client revokes; the adapter never does.
		lab.admin(t, "sys/leases/revoke", lab.root, map[string]any{"lease_id": revoked.id, "sync": true}, nil)
		verifyLogin(newUser, newPass, false)
		waitForLabTime(t, revoked.renewAt)
		start = time.Now()
		freshUser, freshPass, freshGen, err := s.Credentials(t.Context())
		if err != nil || freshUser == newUser || freshGen <= newGen || s.Valid(newGen) {
			t.Fatal("external revocation was not recovered")
		}
		verifyLogin(freshUser, freshPass, true)
		clear(freshPass)
		t.Logf("METRIC revocation_recovery_us=%d", time.Since(start).Microseconds())
		t.Log("PASS real issuance, renewal, confirmed expiration, external revocation, and reissuance")
	})

	t.Run("real-shared-flight", func(t *testing.T) {
		var issued, renewed atomic.Int32
		cfg, _, _, _ := lab.proxy(t, func(r *http.Request) bool {
			switch r.URL.Path {
			case "/v1/database/creds/lifecycle":
				issued.Add(1)
			case "/v1/sys/leases/renew":
				renewed.Add(1)
			}
			return true
		})
		c := newLabClient(t, cfg, lab.role(t, "lease-burst", "50s", "service"))
		s, err := c.NewDatabaseSource(t.Context(), DatabaseConfig{Mount: "database", Role: "lifecycle"})
		if err != nil {
			t.Fatal(err)
		}
		defer s.Close()
		burst := func() uint64 {
			t.Helper()
			start := make(chan struct{})
			results := make(chan uint64, 40)
			for range cap(results) {
				go func() {
					<-start
					g, err := s.Current(t.Context())
					if err != nil {
						g = 0
					}
					results <- g
				}()
			}
			close(start)
			first := <-results
			same := first != 0
			for j := 1; j < cap(results); j++ {
				same = (<-results == first) && same
			}
			if !same {
				t.Fatal("burst did not share a generation")
			}
			return first
		}
		g1 := burst()
		s.mu.Lock()
		due := s.lease.renewAt
		s.mu.Unlock()
		waitForLabTime(t, due)
		if g2 := burst(); g2 != g1 || issued.Load() != 1 || renewed.Load() != 1 {
			t.Fatal("real provider received uncoordinated DB lease requests")
		}
		t.Logf("METRIC real_burst_consumers=40 issuance=%d renewal=%d", issued.Load(), renewed.Load())
	})
	t.Run("two-pool-consumer", func(t *testing.T) {
		creds := lab.role(t, "database-consumer", "50s", "service")
		ctx, cancel := context.WithTimeout(t.Context(), 40*time.Second)
		defer cancel()
		cmd := exec.CommandContext(ctx, consumer, "-test.v=test2json", "-test.run=TestDynamicConsumer|TestFoundationDatabaseConsumer", "-test.timeout=38s")
		cmd.Env = append(os.Environ(),
			"YBF_DB_PORT="+port, "YBF_DB_BAO_ENDPOINT="+lab.endpoint, "YBF_DB_BAO_CA="+lab.caFile, "YBF_DB_PG_CA="+pgCA,
			"YBF_DB_BAO_ROLE_FILE="+labFile(t, dir, "role", creds.RoleID),
			"YBF_DB_BAO_SECRET_FILE="+labFile(t, dir, "secret", creds.SecretID),
			"YBF_DB_PASSWORD_FILE="+labFile(t, dir, "file", filePassword),
			"YBF_DB_NEXT_PASSWORD_FILE="+labFile(t, dir, "next", nextPassword),
		)
		out, err := cmd.CombinedOutput()
		for _, value := range []string{dbPassword, strings.TrimSpace(filePassword), strings.TrimSpace(nextPassword), creds.RoleID, creds.SecretID, lab.root} {
			if bytes.Contains(out, []byte(value)) || bytes.Contains(out, []byte(url.QueryEscape(value))) {
				t.Fatal("fixture material present in child output; suppressed")
			}
		}
		// Test2json output contains only deliberately allowlisted messages.
		for line := range strings.SplitSeq(string(out), "\n") {
			_, msg, ok := strings.Cut(line, ".go:")
			if ok {
				_, msg, _ = strings.Cut(msg, ": ")
				msg = strings.Trim(msg, "\x0e\x16")
				if len(msg) < 300 && (strings.HasPrefix(msg, "PASS ") || strings.HasPrefix(msg, "METRIC ") || strings.HasPrefix(msg, "ASSERT ")) {
					t.Log(msg)
				}
			}
			if (strings.Contains(line, "--- FAIL: Test") || strings.Contains(line, "--- PASS: Test")) && len(line) < 120 {
				t.Log(strings.TrimPrefix(line, "\x16"))
			}
		}
		if err != nil {
			// Saved as a sanitized classifier, never a raw process error.
			t.Fatal("isolated database consumer unsuccessful (output suppressed)")
		}
	})
	t.Logf("METRIC real_lab_ms=%d", time.Since(started).Milliseconds())
}

func labFile(t *testing.T, dir, name, value string) string {
	t.Helper()
	path := filepath.Join(dir, name)
	if err := os.WriteFile(path, []byte(value), 0600); err != nil {
		t.Fatal("cannot create isolated fixture file")
	}
	return path
}
