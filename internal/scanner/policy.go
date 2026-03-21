package scanner

import (
	"encoding/json"
	"os"
)

type PolicyDocument struct {
	Name     string   `json:"name"`
	Version  string   `json:"version"`
	Policies []Policy `json:"policies"`
}

type Policy struct {
	ID           string        `json:"id"`
	Description  string        `json:"description"`
	Protocol     string        `json:"protocol"` // tcp, udp
	Ports        []int         `json:"ports"`
	ScanType     string        `json:"scan_type"`     // connect, syn, xmas, null, udp_payload, etc.
	Interactions []Interaction `json:"interactions"`  // For L7 interactions
}

type Interaction struct {
	Action      string `json:"action"` // send, expect, send_base64, send_hex, read_all
	Data        string `json:"data,omitempty"`
	Pattern     string `json:"pattern,omitempty"` // for expect
	TimeoutMs   int    `json:"timeout_ms,omitempty"`
	SaveAs      string `json:"save_as,omitempty"`
	Description string `json:"description,omitempty"`
}

func LoadPolicy(path string) (*PolicyDocument, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}

	var doc PolicyDocument
	if err := json.Unmarshal(data, &doc); err != nil {
		return nil, err
	}

	return &doc, nil
}
