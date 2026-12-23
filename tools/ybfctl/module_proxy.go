package main

import (
	"errors"
	"net"
	"net/http"
	"path"
	"regexp"
	"strings"
	"time"
)

const historicalModuleRoot = "github.com/legacy-owner/yuyaiq-backend-framework" // synthetic test namespace
const privateModulePatterns = "github.com/yuyaiq,github.com/*/yuyaiq-backend-framework"
const publicModuleProxy = "https://proxy.golang.org"

var moduleProxyPath = regexp.MustCompile(`^/([A-Za-z0-9!._~+/-]+)/(?:@latest|@v/(?:list|[A-Za-z0-9!._~+-]+\.(?:info|mod|zip)))$`)

// A private miss is terminal, including misses in the old namespace.
// The only upstream is for public Go module paths, never for SumDB requests.
func guardedModuleProxy(local http.Handler, publicOrigin string) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		p := r.URL.Path
		if r.Method != http.MethodGet || strings.Contains(strings.ReplaceAll(r.URL.RawPath, "%21", "!"), "%") || r.URL.RawQuery != "" || path.Clean(p) != p {
			http.Error(w, "invalid module request", http.StatusBadRequest)
			return
		}
		match := moduleProxyPath.FindStringSubmatch(p)
		if len(match) != 2 || !strings.Contains(strings.Split(match[1], "/")[0], ".") {
			http.NotFound(w, r)
			return
		}
		module := strings.ToLower(strings.ReplaceAll(match[1], "!", ""))
		if module == "github.com/yuyaiq" || strings.HasPrefix(module, "github.com/yuyaiq/") ||
			protectedModuleRoot(module) {
			local.ServeHTTP(w, r)
			return
		}
		http.Redirect(w, r, publicOrigin+p, http.StatusTemporaryRedirect)
	})
}

func protectedModuleRoot(module string) bool {
	parts := strings.Split(module, "/")
	return len(parts) >= 3 && parts[0] == "github.com" && parts[2] == "yuyaiq-backend-framework"
}

// Bound to the current Go subprocess, not to any machine or service configuration.
func startGuardedModuleProxy(directory string) (string, func(), error) {
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		return "", nil, errors.New("could not start isolated module resolver")
	}
	server := &http.Server{
		Handler:           guardedModuleProxy(http.FileServer(http.Dir(directory)), publicModuleProxy),
		ReadHeaderTimeout: 5 * time.Second,
	}
	go func() { _ = server.Serve(ln) }()
	return "http://" + ln.Addr().String(), func() { _ = server.Close() }, nil
}
