package ports

import (
	"reflect"
	"testing"

	"github.com/TheRogue-Prince/go-scan/internal/config"
)

func TestResolveRangesAndExclusions(t *testing.T) {
	opts := config.DefaultOptions()
	opts.Range = "1-5,10-12"
	opts.ExcludePorts = []string{"2", "11-12"}
	opts.ScanOrder = config.ScanOrderSerial

	got, err := Resolve(opts)
	if err != nil {
		t.Fatalf("Resolve failed: %v", err)
	}
	want := []uint16{1, 3, 4, 5, 10}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("expected %v, got %v", want, got)
	}
}

func TestResolveTopPorts(t *testing.T) {
	opts := config.DefaultOptions()
	opts.Top = true

	got, err := Resolve(opts)
	if err != nil {
		t.Fatalf("Resolve failed: %v", err)
	}
	if len(got) != 1000 {
		t.Fatalf("expected 1000 top TCP ports, got %d", len(got))
	}

	opts.UDP = true
	gotUDP, err := Resolve(opts)
	if err != nil {
		t.Fatalf("Resolve UDP failed: %v", err)
	}
	if len(gotUDP) != 1000 {
		t.Fatalf("expected 1000 top UDP ports, got %d", len(gotUDP))
	}
}

func TestResolveRandomOrderPreservesSet(t *testing.T) {
	opts := config.DefaultOptions()
	opts.Range = "1-100"
	opts.ScanOrder = config.ScanOrderRandom

	got, err := Resolve(opts)
	if err != nil {
		t.Fatalf("Resolve failed: %v", err)
	}
	if len(got) != 100 {
		t.Fatalf("expected 100 ports, got %d", len(got))
	}
	inOrder := true
	for i := 0; i < 100; i++ {
		if got[i] != uint16(i+1) {
			inOrder = false
			break
		}
	}
	if inOrder {
		t.Fatalf("expected random order to permute ports")
	}
}
