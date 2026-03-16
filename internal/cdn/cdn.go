package cdn

import (
	"net/http"
	"strings"
	"time"

	"ipcaster/internal/output"
)

func Test(target string) *output.CDNResult {
	res := &output.CDNResult{
		Headers: make(map[string]string),
	}

	targetURL := target
	if !strings.HasPrefix(target, "http") {
		targetURL = "http://" + target
	}

	client := http.Client{Timeout: 3 * time.Second}
	resp, err := client.Get(targetURL)
	if err != nil {
		return res
	}
	defer resp.Body.Close()

	// Analyze Headers
	server := resp.Header.Get("Server")
	via := resp.Header.Get("Via")
	xCache := resp.Header.Get("X-Cache")
	cfRay := resp.Header.Get("CF-RAY")

	res.Headers["Server"] = server
	res.Headers["Via"] = via
	res.Headers["X-Cache"] = xCache

	if strings.Contains(strings.ToLower(server), "cloudflare") || cfRay != "" {
		res.Detected = true
		res.Name = "Cloudflare"
	} else if strings.Contains(strings.ToLower(server), "akamai") {
		res.Detected = true
		res.Name = "Akamai"
	} else if strings.Contains(strings.ToLower(via), "cloudfront") {
		res.Detected = true
		res.Name = "CloudFront"
	}

	return res
}
