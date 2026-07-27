package output

import (
	"strings"
	"testing"
)

func TestFormatTextColorIsOptIn(t *testing.T) {
	r := &Result{Unicast: &UnicastResult{Target: "example.com", Reachable: true}}

	plain := formatText(r, false)
	if strings.Contains(plain, "\x1b[") {
		t.Fatal("plain text output unexpectedly contains ANSI escapes")
	}
	if !strings.Contains(plain, "Reachable: true") {
		t.Fatalf("plain text output omitted reachability: %q", plain)
	}

	colored := formatText(r, true)
	if !strings.Contains(colored, "\x1b[") {
		t.Fatal("colored output does not contain ANSI escapes")
	}
}

func TestFormatTextIncludesCollectedResults(t *testing.T) {
	r := &Result{
		L7:             &L7Result{HTTPStatus: 200, TLSEnabled: true},
		PolicyResults:  []map[string]interface{}{{"success": true}},
		PluginFindings: []string{"check passed"},
	}
	text := formatText(r, false)
	for _, want := range []string{"[L7]", "[Policy]", "[Plugin]"} {
		if !strings.Contains(text, want) {
			t.Fatalf("text output omitted %s: %q", want, text)
		}
	}
}
