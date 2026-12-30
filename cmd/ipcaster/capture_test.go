package main

import (
	"bytes"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	"github.com/google/gopacket/pcapgo"
	"ipcaster/internal/output"
)

func TestCaptureCLI(t *testing.T) {
	if os.Getenv("IPCASTER_TEST_CLI") == "1" {
		os.Args = append([]string{"ipcaster"}, os.Args[3:]...)
		main()
		os.Exit(0)
	}
	dir := t.TempDir()
	var data bytes.Buffer
	w := pcapgo.NewWriter(&data)
	if err := w.WriteFileHeader(65535, layers.LinkTypeRaw); err != nil {
		t.Fatal(err)
	}
	if err := w.WritePacket(gopacket.CaptureInfo{Length: 20, CaptureLength: 2}, []byte{0x45, 0}); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "capture.star"), []byte("def analyze(report):\n    return 'capture found' if 'capture' in report else None\n"), 0600); err != nil {
		t.Fatal(err)
	}
	run := func(success bool, args ...string) string {
		t.Helper()
		cmd := exec.Command(os.Args[0], append([]string{"-test.run=^TestCaptureCLI$", "--"}, args...)...)
		cmd.Dir = dir
		cmd.Env = append(os.Environ(), "IPCASTER_TEST_CLI=1", "HOME="+dir)
		cmd.Stdin = bytes.NewReader(data.Bytes())
		out, err := cmd.CombinedOutput()
		if (err == nil) != success {
			t.Fatalf("%v: %s (%v)", args, out, err)
		}
		return string(out)
	}
	var res output.Result
	raw := run(true, "--pcap-read", "-", "--json", "--plugins", dir)
	if err := json.Unmarshal([]byte(raw), &res); err != nil || res.Capture == nil || res.Capture.Truncated != 1 || len(res.PluginFindings) != 1 || res.Unicast != nil {
		t.Fatal(raw, err)
	}
	for format, want := range map[string]string{"csv": "frame,time", "markdown": "| frame", "timeline": "From ", "yaml": "packets:"} {
		if got := run(true, "--pcap-read", "-", "--pcap-format", format); !strings.Contains(got, want) {
			t.Fatal(got)
		}
	}
	run(false, "--pcap-read", "-", "--tcp")
	run(false, "--pcap-limit", "2")
	run(false, "--pcap-read", "-", "--json", "--toml")
}
