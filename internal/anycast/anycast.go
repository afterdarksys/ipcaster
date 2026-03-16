package anycast

import (
	"io"
	"net/http"
	"strings"
	"time"

	"ipcaster/internal/output"
)

func Test() *output.AnycastResult {
	res := &output.AnycastResult{
		IsAnycast: false,
		Provider:  "Unknown",
	}

	// 1. Cloudflare Trace
	client := http.Client{Timeout: 3 * time.Second}
	resp, err := client.Get("https://1.1.1.1/cdn-cgi/trace") // 1.1.1.1 is Anycast
	if err == nil {
		defer resp.Body.Close()
		body, _ := io.ReadAll(resp.Body)
		lines := strings.Split(string(body), "\n")
		for _, line := range lines {
			if strings.HasPrefix(line, "colo=") {
				res.PopID = strings.TrimPrefix(line, "colo=")
				res.IsAnycast = true
				res.Provider = "Cloudflare"
				break
			}
		}
	}

	return res
}
