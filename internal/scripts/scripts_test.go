package scripts

import (
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"reflect"
	"testing"

	"github.com/TheRogue-Prince/go-scan/internal/config"
)

func TestDefaultNmapScriptRenderIPv4AndIPv6(t *testing.T) {
	loaded, err := LoadScripts(config.ScriptsDefault)
	if err != nil {
		t.Fatalf("LoadScripts failed: %v", err)
	}
	if len(loaded) != 1 {
		t.Fatalf("expected 1 default script, got %d", len(loaded))
	}

	sc4 := Script{
		File:      loaded[0],
		IP:        netip.MustParseAddr("127.0.0.1"),
		OpenPorts: []uint16{22, 80, 443},
		ExtraArgs: []string{"-sC", "-sV", "--script", "(vuln and safe)"},
	}
	rc4, err := sc4.Render()
	if err != nil {
		t.Fatalf("Render v4 failed: %v", err)
	}
	if rc4.Program != "nmap" || rc4.Shell {
		t.Fatalf("unexpected program/shell: %+v", rc4)
	}
	wantArgs := []string{"-vvv", "-p", "22,80,443", "-4", "127.0.0.1", "-sC", "-sV", "--script", "(vuln and safe)"}
	if !reflect.DeepEqual(rc4.Args, wantArgs) {
		t.Fatalf("expected args %#v, got %#v", wantArgs, rc4.Args)
	}

	sc6 := Script{
		File:      loaded[0],
		IP:        netip.MustParseAddr("::1"),
		OpenPorts: []uint16{8080},
	}
	rc6, err := sc6.Render()
	if err != nil {
		t.Fatalf("Render v6 failed: %v", err)
	}
	wantArgs6 := []string{"-vvv", "-p", "8080", "-6", "::1"}
	if !reflect.DeepEqual(rc6.Args, wantArgs6) {
		t.Fatalf("expected v6 args %#v, got %#v", wantArgs6, rc6.Args)
	}
}

func TestCustomScriptsConfigAndHeaderParsing(t *testing.T) {
	home := t.TempDir()
	scriptsDir := filepath.Join(home, ".rustscan_scripts")
	if err := os.MkdirAll(scriptsDir, 0755); err != nil {
		t.Fatal(err)
	}

	cfgText := fmt.Sprintf("tags = [\"core_approved\", \"example\", \"C#\"]\ndirectory = %q\n", scriptsDir)
	if err := os.WriteFile(filepath.Join(home, ".rustscan_scripts.toml"), []byte(cfgText), 0600); err != nil {
		t.Fatal(err)
	}

	matchingScript := filepath.Join(scriptsDir, "http_check.py")
	matchingBody := `#!/usr/bin/env python3
#tags = ["core_approved", "C#"]
#developer = ["example", "https://example.org"]
#ports_separator = ","
#call_format = "python3 {{script}} {{ip}} {{port}} https://example.invalid/#section"

print("ok")
`
	if err := os.WriteFile(matchingScript, []byte(matchingBody), 0600); err != nil {
		t.Fatal(err)
	}

	nonMatchingScript := filepath.Join(scriptsDir, "skip_me.py")
	nonMatchingBody := `#!/usr/bin/env python3
#tags = ["unapproved"]
#call_format = "python3 {{script}} {{ip}}"
`
	if err := os.WriteFile(nonMatchingScript, []byte(nonMatchingBody), 0600); err != nil {
		t.Fatal(err)
	}

	loaded, err := LoadScripts(config.ScriptsCustom, home)
	if err != nil {
		t.Fatalf("LoadScripts custom failed: %v", err)
	}
	if len(loaded) != 1 {
		t.Fatalf("expected 1 matching custom script, got %d", len(loaded))
	}

	rc, err := (Script{
		File:      loaded[0],
		IP:        netip.MustParseAddr("10.10.10.10"),
		OpenPorts: []uint16{80, 443},
	}).Render()
	if err != nil {
		t.Fatalf("Render custom failed: %v", err)
	}
	wantArgs := []string{matchingScript, "10.10.10.10", "80,443", "https://example.invalid/#section"}
	if rc.Program != "python3" || !reflect.DeepEqual(rc.Args, wantArgs) {
		t.Fatalf("unexpected custom command: %+v", rc)
	}
}

func TestVerifyScriptPrograms(t *testing.T) {
	missingLookPath := func(name string) (string, error) {
		return "", fmt.Errorf("not found: %s", name)
	}
	okLookPath := func(name string) (string, error) {
		return "/usr/bin/" + name, nil
	}

	err := VerifyScriptPrograms([]ScriptFile{{CallFormat: "nmap -vvv -p {{port}} {{ip}}"}}, missingLookPath)
	if err == nil {
		t.Fatalf("expected missing nmap error")
	}

	if err := VerifyScriptPrograms([]ScriptFile{{CallFormat: "nmap -vvv -p {{port}} {{ip}}"}}, okLookPath); err != nil {
		t.Fatalf("unexpected error when nmap exists: %v", err)
	}

	// Leading env assignments, explicit paths, and {{script}} placeholders skip PATH check.
	err = VerifyScriptPrograms([]ScriptFile{
		{CallFormat: "{{script}} {{ip}} {{port}}"},
		{CallFormat: "FOO=bar definitely-not-real"},
		{CallFormat: "/opt/custom/nmap {{ip}}"},
	}, missingLookPath)
	if err != nil {
		t.Fatalf("expected placeholder/path prefixes to skip PATH check, got: %v", err)
	}
}
