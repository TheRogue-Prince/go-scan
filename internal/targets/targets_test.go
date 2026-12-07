package targets

import (
	"context"
	"os"
	"path/filepath"
	"testing"
)

func TestResolveCIDRAndExclusions(t *testing.T) {
	ctx := context.Background()
	resolved, err := Resolve(ctx, []string{"192.168.1.0/30", "::1"}, []string{"192.168.1.1", "192.168.1.2"}, ResolverConfig{})
	if err != nil {
		t.Fatalf("Resolve failed: %v", err)
	}
	// 192.168.1.0/30 has .0, .1, .2, .3; excluding .1 and .2 leaves .0, .3, plus ::1 = 3 targets.
	if len(resolved) != 3 {
		t.Fatalf("expected 3 targets, got %d: %+v", len(resolved), resolved)
	}
	if resolved[0].IP.String() != "192.168.1.0" || resolved[1].IP.String() != "192.168.1.3" || !resolved[2].IsIPv6() {
		t.Fatalf("unexpected resolved targets: %+v", resolved)
	}
}

func TestResolveFromFileAndDeduplicate(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "targets.txt")
	if err := os.WriteFile(path, []byte("# comment\n10.0.0.1\n10.0.0.2,10.0.0.1\n"), 0600); err != nil {
		t.Fatal(err)
	}

	resolved, err := Resolve(context.Background(), []string{path}, nil, ResolverConfig{})
	if err != nil {
		t.Fatalf("Resolve failed: %v", err)
	}
	if len(resolved) != 2 {
		t.Fatalf("expected 2 deduplicated targets, got %d", len(resolved))
	}
}
