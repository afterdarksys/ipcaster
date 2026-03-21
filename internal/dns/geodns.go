package dns

import (
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/url"
	"time"
	"ipcaster/internal/network"
)

type DoHResponse struct {
	Answer []struct {
		Data string `json:"data"`
	} `json:"Answer"`
}

// CheckGeoDNS uses public DoH resolvers to check if the target has GeoDNS steering
func CheckGeoDNS(target string, localIPs []string) bool {
	endpoints := []string{
		"https://cloudflare-dns.com/dns-query",
		"https://dns.google/resolve",
	}

	tr := network.GetHTTPTransport()
	client := &http.Client{Transport: tr, Timeout: 3 * time.Second}
	localIPMap := make(map[string]bool)
	for _, ip := range localIPs {
		localIPMap[ip] = true
	}

	for _, endpoint := range endpoints {
		u, _ := url.Parse(endpoint)
		q := u.Query()
		q.Set("name", target)
		q.Set("type", "A")
		u.RawQuery = q.Encode()

		req, err := http.NewRequest("GET", u.String(), nil)
		if err != nil {
			continue
		}
		req.Header.Set("Accept", "application/dns-json")

		resp, err := client.Do(req)
		if err != nil {
			continue
		}

		body, err := io.ReadAll(resp.Body)
		resp.Body.Close()
		if err != nil {
			continue
		}

		var dohResp DoHResponse
		if err := json.Unmarshal(body, &dohResp); err == nil {
			for _, ans := range dohResp.Answer {
				// If the remote DoH resolver returned an IP we didn't get locally, it's likely Geo-steered
				if !localIPMap[ans.Data] {
					// We could do more robust checks, but this is a good indicator
					// Need to make sure the answer is actually an IP and not an alias (CNAME)
					if netParseIP(ans.Data) {
						return true
					}
				}
			}
		}
	}

	return false
}

// simple helper since net.ParseIP needs import
func netParseIP(s string) bool {
	return net.ParseIP(s) != nil
}
