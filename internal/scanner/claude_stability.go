package scanner

import (
	"context"
	"crypto/tls"
	"errors"
	"net"
	"net/http"
	"sort"
	"sync"
	"time"
)

const (
	claudeStabilityRounds = 5
	claudeStabilityTimeout = 5 * time.Second
	claudeStabilityInterval = 300 * time.Millisecond
)

var claudeStabilityTargets = []struct {
	host string
	endpoint string
}{
	{"api.anthropic.com", "https://api.anthropic.com/v1/models"},
	{"claude.ai", "https://claude.ai/"},
}

// ClaudeStabilityAttempt contains only timing, TLS verification and HTTP status.
// It deliberately excludes IPs, response bodies, headers, cookies and credentials.
type ClaudeStabilityAttempt struct {
	Round int `json:"round"`
	HTTPStatus int `json:"http_status"`
	DurationMS int64 `json:"duration_ms"`
	TLSOK bool `json:"tls_ok"`
	Outcome string `json:"outcome"`
}

type ClaudeStabilityResult struct {
	Host string `json:"host"`
	Total int `json:"total"`
	Responses int `json:"responses"`
	Verified int `json:"verified"`
	Failures int `json:"failures"`
	MinMS int64 `json:"min_ms"`
	MedianMS int64 `json:"median_ms"`
	MaxMS int64 `json:"max_ms"`
	Attempts []ClaudeStabilityAttempt `json:"attempts"`
}

// TestClaudeStability repeatedly opens fresh HTTPS connections through the
// explicitly supplied proxy. There is no system-proxy lookup or direct fallback.
func TestClaudeStability(ctx context.Context, raw string) ([]ClaudeStabilityResult, error) {
	proxy, err := parseProbeProxy(raw)
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithTimeout(ctx, 28*time.Second)
	defer cancel()

	transport := &http.Transport{
		Proxy: http.ProxyURL(proxy),
		DialContext: (&net.Dialer{Timeout: 4 * time.Second}).DialContext,
		TLSHandshakeTimeout: 4 * time.Second,
		ResponseHeaderTimeout: 4 * time.Second,
		TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS12},
		DisableKeepAlives: true,
		ForceAttemptHTTP2: true,
	}
	defer transport.CloseIdleConnections()
	client := &http.Client{
		Transport: transport,
		Timeout: claudeStabilityTimeout,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}

	results := make([]ClaudeStabilityResult, len(claudeStabilityTargets))
	var wg sync.WaitGroup
	for i, target := range claudeStabilityTargets {
		wg.Add(1)
		go func(i int, target struct{ host, endpoint string }) {
			defer wg.Done()
			results[i] = runClaudeStabilityTarget(ctx, client, target.host, target.endpoint, claudeStabilityRounds, claudeStabilityInterval, claudeStabilityTimeout)
		}(i, target)
	}
	wg.Wait()
	if err := ctx.Err(); err != nil {
		return results, err
	}
	return results, nil
}

func runClaudeStabilityTarget(ctx context.Context, client *http.Client, host, endpoint string, rounds int, interval, timeout time.Duration) ClaudeStabilityResult {
	result := ClaudeStabilityResult{Host: host, Attempts: make([]ClaudeStabilityAttempt, 0, rounds)}
	latencies := make([]int64, 0, rounds)
	for round := 1; round <= rounds; round++ {
		attempt := ClaudeStabilityAttempt{Round: round, Outcome: "connection_error"}
		started := time.Now()
		reqCtx, cancel := context.WithTimeout(ctx, timeout)
		req, err := http.NewRequestWithContext(reqCtx, http.MethodGet, endpoint, nil)
		if err == nil {
			req.Header.Set("Accept", "application/json, text/plain, */*")
			req.Header.Set("User-Agent", "claude-environment-check/stability")
			resp, requestErr := client.Do(req)
			if requestErr == nil {
				attempt.HTTPStatus = resp.StatusCode
				attempt.TLSOK = resp.TLS != nil && len(resp.TLS.VerifiedChains) > 0
				attempt.Outcome = "http_response"
				_ = resp.Body.Close()
			} else if errors.Is(reqCtx.Err(), context.DeadlineExceeded) {
				attempt.Outcome = "timeout"
			} else if errors.Is(reqCtx.Err(), context.Canceled) {
				attempt.Outcome = "cancelled"
			} else {
				var ne net.Error
				if errors.As(requestErr, &ne) && ne.Timeout() {
					attempt.Outcome = "timeout"
				}
			}
		}
		cancel()
		attempt.DurationMS = time.Since(started).Milliseconds()
		if attempt.TLSOK {
			result.Verified++
			latencies = append(latencies, attempt.DurationMS)
		}
		if attempt.HTTPStatus != 0 {
			result.Responses++
		}
		result.Attempts = append(result.Attempts, attempt)
		if round < rounds && interval > 0 {
			timer := time.NewTimer(interval)
			select {
			case <-ctx.Done():
				if !timer.Stop() { select { case <-timer.C: default: } }
				round = rounds
			case <-timer.C:
			}
		}
	}
	result.Total = len(result.Attempts)
	result.Failures = result.Total - result.Verified
	if len(latencies) > 0 {
		sort.Slice(latencies, func(i, j int) bool { return latencies[i] < latencies[j] })
		result.MinMS = latencies[0]
		result.MaxMS = latencies[len(latencies)-1]
		mid := len(latencies) / 2
		if len(latencies)%2 == 0 {
			result.MedianMS = (latencies[mid-1] + latencies[mid]) / 2
		} else {
			result.MedianMS = latencies[mid]
		}
	}
	return result
}
