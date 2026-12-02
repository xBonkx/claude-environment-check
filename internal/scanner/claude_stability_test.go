package scanner

import (
	"context"
	"crypto/tls"
	"errors"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"
)

func TestClaudeStabilityRecordsVerifiedHTTPSWithoutCredentials(t *testing.T) {
	var requests atomic.Int32
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		for _, name := range []string{"Authorization", "X-Api-Key", "Cookie"} {
			if r.Header.Get(name) != "" { t.Errorf("unexpected credential header %s", name) }
		}
		w.Header().Add("Set-Cookie", "session=secret; Path=/")
		w.WriteHeader(http.StatusUnauthorized)
	}))
	defer server.Close()
	serverTransport := server.Client().Transport.(*http.Transport)
	transport := &http.Transport{TLSClientConfig: &tls.Config{RootCAs: serverTransport.TLSClientConfig.RootCAs}, DisableKeepAlives: true}
	defer transport.CloseIdleConnections()
	client := &http.Client{Transport: transport, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	got := runClaudeStabilityTarget(context.Background(), client, "api.anthropic.com", server.URL, 3, 0, time.Second)
	if requests.Load() != 3 || got.Total != 3 || got.Responses != 3 || got.Verified != 3 || got.Failures != 0 {
		t.Fatalf("unexpected result: requests=%d result=%+v", requests.Load(), got)
	}
	if got.MinMS > got.MedianMS || got.MedianMS > got.MaxMS || len(got.Attempts) != 3 {
		t.Fatalf("invalid latency statistics: %+v", got)
	}
	for _, attempt := range got.Attempts {
		if attempt.HTTPStatus != http.StatusUnauthorized || !attempt.TLSOK || attempt.Outcome != "http_response" {
			t.Fatalf("unexpected attempt: %+v", attempt)
		}
	}
}

type stabilityRoundTripper func(*http.Request) (*http.Response, error)
func (f stabilityRoundTripper) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestClaudeStabilityCountsTransportFailures(t *testing.T) {
	client := &http.Client{Transport: stabilityRoundTripper(func(*http.Request) (*http.Response, error) {
		return nil, errors.New("simulated network failure")
	})}
	got := runClaudeStabilityTarget(context.Background(), client, "api.anthropic.com", "https://example.invalid/", 2, 0, time.Second)
	if got.Verified != 0 || got.Responses != 0 || got.Failures != 2 || got.MinMS != 0 || len(got.Attempts) != 2 {
		t.Fatalf("unexpected failure summary: %+v", got)
	}
}

func TestClaudeStabilityUsesOnlyExplicitProxyAndNeverFallsBackDirect(t *testing.T) {
	var requests atomic.Int32
	proxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodConnect { t.Errorf("expected CONNECT, got %s", r.Method) }
		if r.Header.Get("Authorization") != "" || r.Header.Get("Cookie") != "" || r.Header.Get("X-Api-Key") != "" {
			t.Error("unexpected credentials sent to proxy")
		}
		requests.Add(1)
		w.WriteHeader(http.StatusBadGateway)
	}))
	defer proxy.Close()
	results, err := TestClaudeStability(context.Background(), proxy.URL)
	if err != nil { t.Fatal(err) }
	if requests.Load() != int32(len(claudeStabilityTargets)*claudeStabilityRounds) {
		t.Fatalf("expected all requests to use explicit proxy, saw %d", requests.Load())
	}
	for _, result := range results {
		if result.Total != claudeStabilityRounds || result.Verified != 0 || result.Failures != claudeStabilityRounds {
			t.Fatalf("unexpected result after proxy failure: %+v", result)
		}
	}
}

func TestClaudeStabilityRejectsProxyCredentials(t *testing.T) {
	if _, err := TestClaudeStability(context.Background(), "http://user:password@127.0.0.1:8080"); err == nil {
		t.Fatal("proxy credentials must not be accepted")
	}
}

func TestClaudeStabilityDoesNotFollowRedirects(t *testing.T) {
	var requests atomic.Int32
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		http.Redirect(w, r, "/login", http.StatusFound)
	}))
	defer server.Close()
	serverTransport := server.Client().Transport.(*http.Transport)
	transport := &http.Transport{TLSClientConfig: &tls.Config{RootCAs: serverTransport.TLSClientConfig.RootCAs}, DisableKeepAlives: true}
	defer transport.CloseIdleConnections()
	client := &http.Client{Transport: transport, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	got := runClaudeStabilityTarget(context.Background(), client, "claude.ai", server.URL, 1, 0, time.Second)
	if requests.Load() != 1 || got.Responses != 1 || got.Verified != 1 || got.Attempts[0].HTTPStatus != http.StatusFound {
		t.Fatalf("redirect was not reported as a single verified response: requests=%d result=%+v", requests.Load(), got)
	}
}
