package scanner

import (
	"context"
	"crypto/tls"
	"errors"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"sync"
	"time"
)

// ProxyProbeResult describes only an unauthenticated request by this tool.
type ProxyProbeResult struct {
	Host       string `json:"host"`
	HTTPStatus int    `json:"http_status"`
	DurationMS int64  `json:"duration_ms"`
	TLSOK      bool   `json:"tls_ok"`
	Outcome    string `json:"outcome"`
}

var proxyProbeTargets = []struct{ host, endpoint string }{
	{"api.openai.com", "https://api.openai.com/v1/models"},
	{"auth.openai.com", "https://auth.openai.com/"},
	{"chatgpt.com", "https://chatgpt.com/"},
	{"api.anthropic.com", "https://api.anthropic.com/v1/models"},
}

func parseProbeProxy(raw string) (*url.URL, error) {
	u, err := url.Parse(raw)
	if err != nil || u.Hostname() == "" || u.User != nil || u.Opaque != "" ||
		(u.Path != "" && u.Path != "/") || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" {
		return nil, errors.New("Укажите URL прокси без учётных данных, пути, параметров и фрагмента")
	}
	switch u.Scheme {
	case "http", "https", "socks5", "socks5h":
	default:
		return nil, errors.New("Поддерживаются HTTP, HTTPS, SOCKS5 и SOCKS5H")
	}
	p, err := strconv.Atoi(u.Port())
	if err != nil || p < 1 || p > 65535 {
		return nil, errors.New("Укажите явный порт прокси от 1 до 65535")
	}
	return u, nil
}

// TestExplicitProxy never uses the system/environment proxy or a direct fallback.
// It sends no API keys, cookies or authenticated model requests.
func TestExplicitProxy(ctx context.Context, raw string) ([]ProxyProbeResult, error) {
	proxy, err := parseProbeProxy(raw)
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithTimeout(ctx, 12*time.Second)
	defer cancel()
	tr := &http.Transport{
		Proxy: http.ProxyURL(proxy),
		DialContext: (&net.Dialer{Timeout: 8*time.Second}).DialContext,
		TLSHandshakeTimeout: 8*time.Second,
		TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS12},
	}
	defer tr.CloseIdleConnections()
	client := &http.Client{Transport: tr, Timeout: 12*time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	results := make([]ProxyProbeResult, len(proxyProbeTargets))
	var wg sync.WaitGroup
	for i, target := range proxyProbeTargets {
		wg.Add(1)
		go func(i int, host, endpoint string) {
			defer wg.Done()
			start := time.Now()
			result := ProxyProbeResult{Host: host, Outcome: "connection_error"}
			req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
			if err == nil {
				req.Header.Set("User-Agent", "environment-check/proxy-diagnostic")
				resp, err := client.Do(req)
				if err == nil {
					defer resp.Body.Close()
					result.HTTPStatus = resp.StatusCode
					result.TLSOK = resp.TLS != nil && len(resp.TLS.VerifiedChains) != 0
					result.Outcome = "http_response"
				} else if ctx.Err() != nil {
					result.Outcome = "timeout"
				} else {
					var ne net.Error
					if errors.As(err, &ne) && ne.Timeout() {
						result.Outcome = "timeout"
					}
				}
			}
			result.DurationMS = time.Since(start).Milliseconds()
			results[i] = result
		}(i, target.host, target.endpoint)
	}
	wg.Wait()
	return results, nil
}
