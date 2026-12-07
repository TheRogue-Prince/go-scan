package toml

import "testing"

func TestParseConfigAndInlineTables(t *testing.T) {
	input := `
# RustScan style config
addresses = ["127.0.0.1", "192.168.1.0/24"]
batch_size = 4_500
greppable = false
range = { start = 1, end = 1000 }
command = ["-A", "-sV"]
url = "https://example.invalid/#section"

[ports]
80 = 1
443 = 1
`
	doc, err := Parse(input)
	if err != nil {
		t.Fatalf("Parse failed: %v", err)
	}

	addrs, ok := doc.GetStringSlice("addresses")
	if !ok || len(addrs) != 2 || addrs[0] != "127.0.0.1" {
		t.Fatalf("unexpected addresses: %#v (ok=%v)", addrs, ok)
	}
	bs, ok := doc.GetInt("batch_size")
	if !ok || bs != 4500 {
		t.Fatalf("unexpected batch_size: %d (ok=%v)", bs, ok)
	}
	g, ok := doc.GetBool("greppable")
	if !ok || g {
		t.Fatalf("unexpected greppable: %v (ok=%v)", g, ok)
	}
	u, ok := doc.GetString("url")
	if !ok || u != "https://example.invalid/#section" {
		t.Fatalf("unexpected url: %q", u)
	}
	rng, ok := doc.GetTable("range")
	if !ok {
		t.Fatalf("expected inline range table")
	}
	start, _ := rng.GetInt("start")
	end, _ := rng.GetInt("end")
	if start != 1 || end != 1000 {
		t.Fatalf("unexpected range table: start=%d end=%d", start, end)
	}
	portsTbl, ok := doc.GetTable("ports")
	if !ok || len(portsTbl) != 2 {
		t.Fatalf("unexpected ports table: %#v", portsTbl)
	}
}

func TestParseMultiLineAndNestedArrays(t *testing.T) {
	input := `
range = [
  [1, 100],
  [200, 300],
]
tags = [
  "core_approved", # comment
  "C#",
]
`
	doc, err := Parse(input)
	if err != nil {
		t.Fatalf("Parse failed: %v", err)
	}
	tags, ok := doc.GetStringSlice("tags")
	if !ok || len(tags) != 2 || tags[1] != "C#" {
		t.Fatalf("unexpected tags: %#v", tags)
	}
	if _, exists := doc["range"]; !exists {
		t.Fatalf("expected range key")
	}
}
