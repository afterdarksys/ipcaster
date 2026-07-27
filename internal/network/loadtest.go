package network

import (
	"context"
	"fmt"
	"net/http"
	"net/url"
	"sort"
	"strings"
	"sync"
	"time"
)

// LoadTestConfig intentionally keeps tests bounded. It is for authorized
// service diagnostics, not open-ended traffic generation.
type LoadTestConfig struct {
	URL         string
	Method      string
	ProxyURL    string
	Duration    time.Duration
	Concurrency int
	Rate        int // aggregate requests/sec; zero means no rate limit
}

type LoadTestResult struct {
	Requests        int            `json:"requests" toml:"requests"`
	Succeeded       int            `json:"succeeded" toml:"succeeded"`
	Failed          int            `json:"failed" toml:"failed"`
	Blocked         int            `json:"blocked" toml:"blocked"`
	StatusCodes     map[int]int    `json:"status_codes" toml:"status_codes"`
	Backends        map[string]int `json:"backends,omitempty" toml:"backends,omitempty"`
	MinLatencyMs    float64        `json:"min_latency_ms" toml:"min_latency_ms"`
	AvgLatencyMs    float64        `json:"avg_latency_ms" toml:"avg_latency_ms"`
	MaxLatencyMs    float64        `json:"max_latency_ms" toml:"max_latency_ms"`
	ErrorSamples    []string       `json:"error_samples,omitempty" toml:"error_samples,omitempty"`
	FirewallSignals []string       `json:"firewall_signals,omitempty" toml:"firewall_signals,omitempty"`
}

func RunLoadTest(cfg LoadTestConfig) (*LoadTestResult, error) {
	if _, err := url.ParseRequestURI(cfg.URL); err != nil {
		return nil, fmt.Errorf("invalid URL: %w", err)
	}
	if !strings.HasPrefix(cfg.URL, "http://") && !strings.HasPrefix(cfg.URL, "https://") {
		return nil, fmt.Errorf("URL must use http or https")
	}
	if cfg.Duration <= 0 || cfg.Duration > time.Minute {
		return nil, fmt.Errorf("duration must be between 1ns and 1m")
	}
	if cfg.Concurrency < 1 || cfg.Concurrency > 50 {
		return nil, fmt.Errorf("concurrency must be between 1 and 50")
	}
	if cfg.Rate < 0 || cfg.Rate > 100 {
		return nil, fmt.Errorf("rate must be between 0 and 100 requests/sec")
	}
	if cfg.Method == "" {
		cfg.Method = http.MethodGet
	}
	transport := http.DefaultTransport.(*http.Transport).Clone()
	if cfg.ProxyURL != "" {
		proxy, err := url.Parse(cfg.ProxyURL)
		if err != nil {
			return nil, fmt.Errorf("invalid proxy URL: %w", err)
		}
		transport.Proxy = http.ProxyURL(proxy)
	}
	client := &http.Client{Transport: transport, Timeout: 15 * time.Second}
	ctx, cancel := context.WithTimeout(context.Background(), cfg.Duration)
	defer cancel()
	result := &LoadTestResult{StatusCodes: map[int]int{}, Backends: map[string]int{}}
	var mu sync.Mutex
	var totalLatency time.Duration
	var rate <-chan time.Time
	var ticker *time.Ticker
	if cfg.Rate > 0 {
		ticker = time.NewTicker(time.Second / time.Duration(cfg.Rate))
		defer ticker.Stop()
		rate = ticker.C
	}
	var wg sync.WaitGroup
	for range cfg.Concurrency {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for {
				if rate != nil {
					select {
					case <-ctx.Done():
						return
					case <-rate:
					}
				} else {
					select {
					case <-ctx.Done():
						return
					default:
					}
				}
				started := time.Now()
				req, err := http.NewRequestWithContext(ctx, cfg.Method, cfg.URL, nil)
				if err == nil {
					resp, requestErr := client.Do(req)
					err = requestErr
					if resp != nil {
						_ = resp.Body.Close()
						latency := time.Since(started)
						mu.Lock()
						result.Requests++
						result.StatusCodes[resp.StatusCode]++
						totalLatency += latency
						latencyMs := float64(latency) / float64(time.Millisecond)
						if result.Succeeded == 0 && result.Failed == 0 {
							result.MinLatencyMs, result.MaxLatencyMs = latencyMs, latencyMs
						} else {
							if latencyMs < result.MinLatencyMs {
								result.MinLatencyMs = latencyMs
							}
							if latencyMs > result.MaxLatencyMs {
								result.MaxLatencyMs = latencyMs
							}
						}
						if resp.StatusCode >= 200 && resp.StatusCode < 400 {
							result.Succeeded++
						} else {
							result.Failed++
						}
						if isBlockedStatus(resp.StatusCode) {
							result.Blocked++
							result.FirewallSignals = appendUnique(result.FirewallSignals, fmt.Sprintf("HTTP %d", resp.StatusCode))
						}
						if backend := backendID(resp); backend != "" {
							result.Backends[backend]++
						}
						mu.Unlock()
						continue
					}
				}
				if ctx.Err() != nil {
					return
				}
				mu.Lock()
				result.Requests++
				result.Failed++
				if len(result.ErrorSamples) < 5 {
					result.ErrorSamples = append(result.ErrorSamples, err.Error())
				}
				mu.Unlock()
			}
		}()
	}
	wg.Wait()
	if result.Requests > 0 {
		result.AvgLatencyMs = float64(totalLatency) / float64(result.Requests) / float64(time.Millisecond)
	}
	return result, nil
}

func isBlockedStatus(code int) bool { return code == 401 || code == 403 || code == 407 || code == 429 }
func appendUnique(items []string, value string) []string {
	for _, item := range items {
		if item == value {
			return items
		}
	}
	return append(items, value)
}
func backendID(resp *http.Response) string {
	for _, key := range []string{"X-Served-By", "X-Backend", "X-Upstream", "X-Envoy-Upstream-Service-Time", "Via"} {
		if value := resp.Header.Get(key); value != "" {
			return key + "=" + value
		}
	}
	return ""
}

// SortedStatusCodes makes reports deterministic for text consumers.
func SortedStatusCodes(status map[int]int) []int {
	keys := make([]int, 0, len(status))
	for code := range status {
		keys = append(keys, code)
	}
	sort.Ints(keys)
	return keys
}
