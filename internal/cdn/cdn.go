package cdn

import (
	"crypto/tls"
	"net/http"
	"strings"
	"time"

	"ipcaster/internal/network"
	"ipcaster/internal/output"
)

func Test(target string) *output.CDNResult {
	res := &output.CDNResult{
		Headers: make(map[string]string),
	}

	targetURL := target
	if !strings.HasPrefix(target, "http") {
		targetURL = "https://" + target
	}

	tr := network.GetHTTPTransport()
	tr.TLSClientConfig = &tls.Config{InsecureSkipVerify: true}

	client := &http.Client{Transport: tr, Timeout: 3 * time.Second}
	
	resp, err := client.Get(targetURL)
	if err != nil {
		// Fallback to HTTP
		if strings.HasPrefix(targetURL, "https://") {
			targetURL = "http://" + target
			resp, err = client.Get(targetURL)
			if err != nil {
				return res
			}
		} else {
			return res
		}
	}
	defer resp.Body.Close()

	// Analyze Headers for Fingerprints
	headers := resp.Header
	
	// Safe extraction for output
	for _, h := range []string{"Server", "Via", "X-Cache", "CF-RAY", "X-Amz-Cf-Id", "X-Fastly-Request-ID", "X-Vercel-Id", "X-Sucuri-ID", "X-Iinfo", "X-NF-Request-ID"} {
		if val := headers.Get(h); val != "" {
			res.Headers[h] = val
		}
	}

	server := strings.ToLower(headers.Get("Server"))
	via := strings.ToLower(headers.Get("Via"))

	// Heuristic rules for CDNs
	if headers.Get("CF-RAY") != "" || strings.Contains(server, "cloudflare") {
		res.Detected = true
		res.Name = "Cloudflare"
	} else if headers.Get("X-Amz-Cf-Id") != "" || strings.Contains(via, "cloudfront") || strings.Contains(server, "cloudfront") {
		res.Detected = true
		res.Name = "Amazon CloudFront"
	} else if headers.Get("X-Fastly-Request-ID") != "" || strings.Contains(server, "fastly") {
		res.Detected = true
		res.Name = "Fastly"
	} else if strings.Contains(server, "akamai") || headers.Get("X-Akamai-Edgescape") != "" {
		res.Detected = true
		res.Name = "Akamai"
	} else if headers.Get("X-Vercel-Id") != "" || strings.Contains(server, "vercel") {
		res.Detected = true
		res.Name = "Vercel"
	} else if headers.Get("X-NF-Request-ID") != "" || strings.Contains(server, "netlify") {
		res.Detected = true
		res.Name = "Netlify"
	} else if headers.Get("X-Iinfo") != "" || strings.Contains(headers.Get("X-CDN"), "Incapsula") {
		res.Detected = true
		res.Name = "Imperva / Incapsula"
	} else if headers.Get("X-Sucuri-ID") != "" || strings.Contains(server, "sucuri") {
		res.Detected = true
		res.Name = "Sucuri Cloudproxy"
	} else if strings.Contains(server, "bunnycdn") {
		res.Detected = true
		res.Name = "BunnyCDN"
	} else if strings.Contains(server, "netdna") || strings.Contains(server, "stackpath") {
		res.Detected = true
		res.Name = "StackPath / MaxCDN"
	} else if strings.Contains(server, "cachefly") {
		res.Detected = true
		res.Name = "CacheFly"
	} else if strings.Contains(via, "google") {
		res.Detected = true
		res.Name = "Google Cloud CDN"
	}

	return res
}
