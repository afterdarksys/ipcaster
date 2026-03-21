package network

import (
	"context"
	"net"
	"net/http"
	"net/url"
	"time"

	"github.com/spf13/viper"
	"golang.org/x/net/proxy"
)

// GetHTTPTransport returns an http.Transport configured with the global proxy
func GetHTTPTransport() *http.Transport {
	tr := &http.Transport{
		Proxy: http.ProxyFromEnvironment,
	}

	proxyStr := viper.GetString("proxy")
	if proxyStr != "" {
		if proxyURL, err := url.Parse(proxyStr); err == nil {
			tr.Proxy = http.ProxyURL(proxyURL)
		}
	}
	return tr
}

// DialContext creates a proxy-aware dialer connection
func DialContext(ctx context.Context, network, addr string) (net.Conn, error) {
	proxyStr := viper.GetString("proxy")
	if proxyStr != "" {
		if proxyURL, err := url.Parse(proxyStr); err == nil {
			dialer, err := proxy.FromURL(proxyURL, proxy.Direct)
			if err == nil {
				// x/net/proxy doesn't natively support DialContext well, fallback to timeout 
				if ctxDialer, ok := dialer.(proxy.ContextDialer); ok {
					return ctxDialer.DialContext(ctx, network, addr)
				}
				return dialer.Dial(network, addr)
			}
		}
	}
	
	d := net.Dialer{Timeout: 3 * time.Second}
	return d.DialContext(ctx, network, addr)
}

// DialTimeout creates a proxy-aware dialer connection with timeout
func DialTimeout(network, addr string, timeout time.Duration) (net.Conn, error) {
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	return DialContext(ctx, network, addr)
}
