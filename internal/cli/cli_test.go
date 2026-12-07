package cli

import (
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"testing"

	"github.com/TheRogue-Prince/go-scan/internal/config"
)

func TestParseArgsNmapPassthrough(t *testing.T) {
	opts, err := ParseArgs([]string{
		"-n", "-a", "127.0.0.1,10.0.0.1", "-p", "80,443", "-b", "100", "-t", "500",
		"--tries", "0", "--scan-order", "random", "--", "-sC", "-sV", "--script", "(vuln and safe)",
	})
	if err != nil {
		t.Fatalf("ParseArgs failed: %v", err)
	}

	if !reflect.DeepEqual(opts.Addresses, []string{"127.0.0.1", "10.0.0.1"}) {
		t.Fatalf("unexpected addresses: %#v", opts.Addresses)
	}
	if !reflect.DeepEqual(opts.Ports, []string{"80", "443"}) {
		t.Fatalf("unexpected ports: %#v", opts.Ports)
	}
	if opts.BatchSize != 100 || opts.Timeout != 500 || opts.Tries != 1 {
		t.Fatalf("unexpected timing opts: %+v", opts)
	}
	if opts.ScanOrder != config.ScanOrderRandom {
		t.Fatalf("expected Random scan order, got %s", opts.ScanOrder)
	}
	wantCmd := []string{"-sC", "-sV", "--script", "(vuln and safe)"}
	if !reflect.DeepEqual(opts.Command, wantCmd) {
		t.Fatalf("expected command %#v, got %#v", wantCmd, opts.Command)
	}
}

func TestCLIArgumentsOverrideConfig(t *testing.T) {
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "rustscan.toml")
	cfgContent := `
addresses = ["127.0.0.1"]
range = { start = 1, end = 100 }
batch_size = 25000
timeout = 1000
tries = 1
scan_order = "Random"
scripts = "custom"
greppable = false
command = ["-A"]
`
	if err := os.WriteFile(cfgPath, []byte(cfgContent), 0600); err != nil {
		t.Fatal(err)
	}

	opts, err := ParseArgs([]string{
		"-c", cfgPath,
		"-a", "192.168.0.1",
		"-r", "8600-8650",
		"-b", "100",
		"-t", "1500", // explicit default must still override config
		"--tries", "3",
		"--scan-order", "serial",
		"--scripts", "none",
		"-g",
		"--", "-sV",
	})
	if err != nil {
		t.Fatalf("ParseArgs failed: %v", err)
	}

	if !reflect.DeepEqual(opts.Addresses, []string{"192.168.0.1"}) {
		t.Fatalf("addresses not overridden: %#v", opts.Addresses)
	}
	if opts.Range != "8600-8650" {
		t.Fatalf("range not overridden: %q", opts.Range)
	}
	if opts.BatchSize != 100 || opts.Timeout != 1500 || opts.Tries != 3 {
		t.Fatalf("unexpected numeric overrides: %+v", opts)
	}
	if opts.ScanOrder != config.ScanOrderSerial || opts.Scripts != config.ScriptsNone || !opts.Greppable {
		t.Fatalf("unexpected enum/bool overrides: %+v", opts)
	}
	if !reflect.DeepEqual(opts.Command, []string{"-sV"}) {
		t.Fatalf("command not overridden: %#v", opts.Command)
	}
}

func TestConfigFillsUnspecifiedCLIOptions(t *testing.T) {
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "rustscan.toml")
	cfgContent := `
addresses = ["127.0.0.1"]
range = [[1, 100], [200, 300]]
batch_size = 25000
timeout = 1000
tries = 3
scan_order = "Random"
greppable = true
closed = true
interval = 25
command = ["-A"]
`
	if err := os.WriteFile(cfgPath, []byte(cfgContent), 0600); err != nil {
		t.Fatal(err)
	}

	opts, err := ParseArgs([]string{"-c", cfgPath, "-a", "192.168.0.1"})
	if err != nil {
		t.Fatalf("ParseArgs failed: %v", err)
	}

	if !reflect.DeepEqual(opts.Addresses, []string{"192.168.0.1"}) {
		t.Fatalf("unexpected addresses: %#v", opts.Addresses)
	}
	if opts.Range != "1-100,200-300" || opts.BatchSize != 25000 || opts.Timeout != 1000 || opts.Tries != 3 {
		t.Fatalf("config fill mismatch: %+v", opts)
	}
	if opts.ScanOrder != config.ScanOrderRandom || !opts.Greppable || !opts.Closed || opts.Interval != 25 {
		t.Fatalf("config flags mismatch: %+v", opts)
	}
	if !reflect.DeepEqual(opts.Command, []string{"-A"}) {
		t.Fatalf("command mismatch: %#v", opts.Command)
	}
}

func TestMalformedRangesRejected(t *testing.T) {
	bad := []string{"", "300-200", "1-100,", "1-2-3", "a-b", "1-70000"}
	for _, r := range bad {
		if _, err := ParseArgs([]string{"-n", "-a", "127.0.0.1", "-r", r}); err == nil {
			t.Fatalf("expected error for malformed range %q", r)
		}
	}
}

func TestUlimitValidationOnWindows(t *testing.T) {
	_, err := ParseArgs([]string{"-n", "-a", "127.0.0.1", "-u", "5000"})
	if runtime.GOOS == "windows" && err == nil {
		t.Fatalf("expected --ulimit error on Windows")
	}
	if runtime.GOOS != "windows" && err != nil {
		t.Fatalf("unexpected --ulimit error on non-Windows: %v", err)
	}
}
