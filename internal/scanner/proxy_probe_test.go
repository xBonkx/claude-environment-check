package scanner

import (
	"context"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
)

func TestParseProbeProxy(t *testing.T) {
	for _, raw := range []string{"http://127.0.0.1:8080", "https://proxy.example:443", "socks5://[::1]:1080", "socks5h://localhost:1080"} {
		if _, err := parseProbeProxy(raw); err != nil { t.Fatalf("%s: %v", raw, err) }
	}
	for _, raw := range []string{"", "127.0.0.1:8080", "ftp://localhost:21", "http://localhost", "http://localhost:0", "http://localhost:65536", "http://user:password@localhost:80", "http://localhost:80/path", "http://localhost:80?a=secret", "http://localhost:80/#secret"} {
		if _, err := parseProbeProxy(raw); err == nil { t.Fatalf("accepted invalid proxy: %q", raw) }
	}
}

func TestExplicitProxyDoesNotFallBackToDirect(t *testing.T) {
	var seen atomic.Int32
	proxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodConnect { t.Errorf("expected CONNECT, got %s", r.Method) }
		if r.Header.Get("Authorization") != "" || r.Header.Get("Cookie") != "" { t.Error("unexpected credentials") }
		seen.Add(1)
		w.WriteHeader(http.StatusBadGateway)
	}))
	defer proxy.Close()
	results, err := TestExplicitProxy(context.Background(), proxy.URL)
	if err != nil { t.Fatal(err) }
	if len(results) != len(proxyProbeTargets) || seen.Load() != int32(len(proxyProbeTargets)) {
		t.Fatalf("unexpected requests: %d / %d", seen.Load(), len(results))
	}
	for _, result := range results {
		if result.Outcome != "connection_error" || result.TLSOK || result.HTTPStatus != 0 {
			t.Fatalf("unexpected observation: %+v", result)
		}
	}
}
