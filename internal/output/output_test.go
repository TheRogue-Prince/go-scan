package output

import (
	"bytes"
	"strings"
	"testing"

	"github.com/TheRogue-Prince/go-scan/internal/config"
)

func TestPrintOpeningBanner(t *testing.T) {
	var out, errBuf bytes.Buffer
	p := &Printer{Out: &out, Err: &errBuf}
	p.PrintOpening(config.DefaultOptions())

	want := "================================\n          GO-SCAN\n    Modern Port Scanner\n================================"
	if !strings.Contains(out.String(), want) {
		t.Fatalf("expected banner %q in output:\n%s", want, out.String())
	}
}

func TestPrintOpeningSuppressedByFlags(t *testing.T) {
	for _, tc := range []struct {
		name string
		opts config.Options
		p    Printer
	}{
		{name: "no-banner", opts: config.Options{NoBanner: true}},
		{name: "accessible", opts: config.Options{Accessible: true}, p: Printer{Accessible: true}},
		{name: "greppable", opts: config.Options{Greppable: true}, p: Printer{Greppable: true}},
	} {
		var out, errBuf bytes.Buffer
		tc.p.Out = &out
		tc.p.Err = &errBuf
		tc.p.PrintOpening(tc.opts)
		if out.Len() != 0 {
			t.Fatalf("%s: expected empty output, got %q", tc.name, out.String())
		}
	}
}
