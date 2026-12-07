package main

import (
	"bytes"
	"context"
	"fmt"
	"net"
	"reflect"
	"strings"
	"testing"

	"github.com/TheRogue-Prince/go-scan/internal/scripts"
)

func TestEndToEndNmapHandoff(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	port := ln.Addr().(*net.TCPAddr).Port

	var captured []scripts.RenderedCommand
	mockRunner := func(_ context.Context, rc scripts.RenderedCommand) (string, error) {
		captured = append(captured, rc)
		return "Nmap scan report for 127.0.0.1\n", nil
	}
	okLookPath := func(name string) (string, error) {
		return "/usr/bin/" + name, nil
	}

	var stdout, stderr bytes.Buffer
	code := run(
		context.Background(),
		[]string{
			"-n", "--no-banner", "-a", "127.0.0.1",
			"-p", fmt.Sprintf("%d", port),
			"--", "-sC", "-sV",
		},
		&stdout,
		&stderr,
		mockRunner,
		okLookPath,
	)

	if code != 0 {
		t.Fatalf("expected exit 0, got %d (stderr=%s)", code, stderr.String())
	}
	if len(captured) != 1 {
		t.Fatalf("expected 1 nmap invocation, got %d", len(captured))
	}
	wantArgs := []string{"-vvv", "-p", fmt.Sprintf("%d", port), "-4", "127.0.0.1", "-sC", "-sV"}
	if captured[0].Program != "nmap" || !reflect.DeepEqual(captured[0].Args, wantArgs) {
		t.Fatalf("unexpected nmap command: %+v", captured[0])
	}
	out := stdout.String()
	if !strings.Contains(out, fmt.Sprintf("Open 127.0.0.1:%d", port)) {
		t.Fatalf("expected Open output, got:\n%s", out)
	}
	if !strings.Contains(out, "Nmap scan report for 127.0.0.1") {
		t.Fatalf("expected Nmap output printed, got:\n%s", out)
	}
}

func TestEndToEndGreppableAndNoNmap(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	port := ln.Addr().(*net.TCPAddr).Port

	called := false
	mockRunner := func(_ context.Context, _ scripts.RenderedCommand) (string, error) {
		called = true
		return "", nil
	}
	missingLookPath := func(name string) (string, error) {
		return "", fmt.Errorf("missing %s", name)
	}

	var stdout, stderr bytes.Buffer
	code := run(
		context.Background(),
		[]string{"-n", "-g", "-a", "127.0.0.1", "-p", fmt.Sprintf("%d", port)},
		&stdout,
		&stderr,
		mockRunner,
		missingLookPath,
	)
	if code != 0 || called {
		t.Fatalf("greppable mode failed: code=%d called=%v stderr=%s", code, called, stderr.String())
	}
	wantLine := fmt.Sprintf("127.0.0.1 -> [%d]\n", port)
	if stdout.String() != wantLine {
		t.Fatalf("expected greppable output %q, got %q", wantLine, stdout.String())
	}
}

func TestMissingNmapFailsEarly(t *testing.T) {
	missingLookPath := func(name string) (string, error) {
		return "", fmt.Errorf("not found: %s", name)
	}
	var stdout, stderr bytes.Buffer
	code := run(
		context.Background(),
		[]string{"-n", "-a", "127.0.0.1", "-p", "80"},
		&stdout,
		&stderr,
		nil,
		missingLookPath,
	)
	if code != 1 {
		t.Fatalf("expected exit code 1 when nmap missing, got %d", code)
	}
	if !strings.Contains(stderr.String(), "nmap") {
		t.Fatalf("expected stderr to mention nmap, got %q", stderr.String())
	}
}
