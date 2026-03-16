package l7

import (
	"crypto/tls"
	"net/http"
	"strings"
	"time"

	"ipcaster/internal/output"
)

func Test(target string) *output.L7Result {
	res := &output.L7Result{}
	
	targetURL := target
	if !strings.HasPrefix(target, "http") {
		targetURL = "https://" + target
	}

	// 1. Check TLS Handshake & Filtering
	tr := &http.Transport{
		TLSClientConfig: &tls.Config{InsecureSkipVerify: true},
	}
	client := &http.Client{Transport: tr, Timeout: 3 * time.Second}
	
	resp, err := client.Get(targetURL)
	if err == nil {
		res.HTTPStatus = resp.StatusCode
		res.TLSEnabled = resp.TLS != nil
		resp.Body.Close()

		// Simple filtering check: 403 or Block page title
		if resp.StatusCode == 403 {
			res.Filtered = true
		}
	}

	return res
}
