package routing

import (
	"encoding/json"
	"fmt"
	"net/http"
	"time"

	"ipcaster/internal/output"
)

type bgpViewResponse struct {
	Status string `json:"status"`
	Data   struct {
		IP       string `json:"ip"`
		Prefixes []struct {
			Prefix string `json:"prefix"`
			Asn    struct {
				Asn         int    `json:"asn"`
				Name        string `json:"name"`
				Description string `json:"description"`
				CountryCode string `json:"country_code"`
			} `json:"asn"`
		} `json:"prefixes"`
	} `json:"data"`
}

// GetBGPInfo fetches routing intelligence for an IP from BGPView
func GetBGPInfo(ip string) *output.BGPInfo {
	client := http.Client{Timeout: 3 * time.Second}
	url := fmt.Sprintf("https://api.bgpview.io/ip/%s", ip)
	
	req, err := http.NewRequest("GET", url, nil)
	if err != nil {
		return nil
	}

	resp, err := client.Do(req)
	if err != nil {
		return nil
	}
	defer resp.Body.Close()

	var result bgpViewResponse
	if err := json.NewDecoder(resp.Body).Decode(&result); err != nil {
		return nil
	}

	if result.Status == "ok" && len(result.Data.Prefixes) > 0 {
		p := result.Data.Prefixes[0]
		return &output.BGPInfo{
			ASN:          fmt.Sprintf("AS%d", p.Asn.Asn),
			Prefix:       p.Prefix,
			Organization: p.Asn.Name,
			Country:      p.Asn.CountryCode,
		}
	}

	return nil
}
