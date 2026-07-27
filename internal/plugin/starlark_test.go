package plugin

import (
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"ipcaster/internal/output"
)

func TestRunCollectsStringAndListFindings(t *testing.T) {
	dir := t.TempDir()
	writePlugin(t, dir, "a.star", `def analyze(result_json):
    if '"unicast"' not in result_json:
        fail("result was not supplied as JSON")
    return "reachable"
`)
	writePlugin(t, dir, "b.star", `def analyze(result_json):
    return ["uses TLS", "has DNS records"]
`)
	writePlugin(t, dir, "c.star", `def analyze(result_json):
    return ("has a route",)
`)

	result := &output.Result{Unicast: &output.UnicastResult{Target: "example.com"}}
	if err := Run(dir, result); err != nil {
		t.Fatalf("Run() error = %v", err)
	}
	want := []string{
		"[a.star] reachable",
		"[b.star] uses TLS",
		"[b.star] has DNS records",
		"[c.star] has a route",
	}
	if !reflect.DeepEqual(result.PluginFindings, want) {
		t.Errorf("PluginFindings = %#v, want %#v", result.PluginFindings, want)
	}
}

func TestRunContinuesAfterPluginFailure(t *testing.T) {
	dir := t.TempDir()
	writePlugin(t, dir, "bad.star", `def analyze(result_json):
    return ["valid", 42]
`)
	writePlugin(t, dir, "good.star", `def analyze(result_json):
    return "still ran"
`)

	result := &output.Result{}
	err := Run(dir, result)
	if err == nil || !strings.Contains(err.Error(), "bad.star") {
		t.Fatalf("Run() error = %v, want error naming bad.star", err)
	}
	if want := []string{"[good.star] still ran"}; !reflect.DeepEqual(result.PluginFindings, want) {
		t.Errorf("PluginFindings = %#v, want %#v", result.PluginFindings, want)
	}
}

func TestRunRejectsMissingAnalyzeAndNilResult(t *testing.T) {
	dir := t.TempDir()
	writePlugin(t, dir, "missing.star", `value = "not a plugin"`)

	if err := Run(dir, nil); err == nil || !strings.Contains(err.Error(), "cannot be nil") {
		t.Errorf("Run(nil) error = %v, want nil-result error", err)
	}
	if err := Run(dir, &output.Result{}); err == nil || !strings.Contains(err.Error(), "does not define analyze") {
		t.Errorf("Run() error = %v, want missing-analyze error", err)
	}
}

func writePlugin(t *testing.T, dir, name, source string) {
	t.Helper()
	if err := os.WriteFile(filepath.Join(dir, name), []byte(source), 0o600); err != nil {
		t.Fatalf("write plugin: %v", err)
	}
}
