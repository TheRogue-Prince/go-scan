package config

import (
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"

	"github.com/TheRogue-Prince/go-scan/internal/toml"
)

// Version is the Go-Scan version string matching RustScan feature parity.
const Version = "2.3.0"

// ScanOrder controls port iteration order.
type ScanOrder string

const (
	ScanOrderSerial ScanOrder = "Serial"
	ScanOrderRandom ScanOrder = "Random"
)

// ScriptsMode controls post-scan script / Nmap execution.
type ScriptsMode string

const (
	ScriptsNone    ScriptsMode = "none"
	ScriptsDefault ScriptsMode = "default"
	ScriptsCustom  ScriptsMode = "custom"
)

// PortRange represents an inclusive start-end port range.
type PortRange struct {
	Start uint16
	End   uint16
}

// Options holds the resolved runtime configuration for a scan.
type Options struct {
	Addresses        []string
	ExcludeAddresses []string
	Ports            []string
	Range            string
	ConfigRanges     []PortRange
	ExcludePorts     []string
	NoConfig         bool
	NoBanner         bool
	ConfigPath       string
	Greppable        bool
	Accessible       bool
	Resolver         string
	BatchSize        int
	Timeout          int // milliseconds
	Ulimit           *int
	Tries            int
	ScanOrder        ScanOrder
	Scripts          ScriptsMode
	Top              bool
	UDP              bool
	Closed           bool
	Interval         int // milliseconds
	NoNmap           bool
	Command          []string
	Help             bool
	Version          bool

	// ConfigPorts preserves `ports = [...]` from TOML so `--top` can use
	// configured top ports when specified, matching RustScan's behavior.
	ConfigPorts []string
}

// DefaultOptions returns RustScan's exact default configuration values.
func DefaultOptions() Options {
	return Options{
		BatchSize: 4500,
		Timeout:   1500,
		Tries:     1,
		ScanOrder: ScanOrderSerial,
		Scripts:   ScriptsDefault,
	}
}

// ValidatePlatform checks OS-specific option constraints matching RustScan.
func (o Options) ValidatePlatform() error {
	if runtime.GOOS == "windows" && o.Ulimit != nil {
		return fmt.Errorf("--ulimit is only supported on Unix-like operating systems. On Windows, use --batch-size (-b) to control scan concurrency")
	}
	return nil
}

// ParseScanOrder parses a case-insensitive scan order string.
func ParseScanOrder(s string) (ScanOrder, error) {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "serial":
		return ScanOrderSerial, nil
	case "random":
		return ScanOrderRandom, nil
	default:
		return "", fmt.Errorf("invalid scan order %q (expected Serial or Random)", s)
	}
}

// ParseScriptsMode parses a case-insensitive scripts mode string.
func ParseScriptsMode(s string) (ScriptsMode, error) {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "none":
		return ScriptsNone, nil
	case "default":
		return ScriptsDefault, nil
	case "custom":
		return ScriptsCustom, nil
	default:
		return "", fmt.Errorf("invalid scripts mode %q (expected none, default, or custom)", s)
	}
}

// ParseRanges parses comma-separated start-end pairs (e.g. "1-500,1000-2500").
func ParseRanges(input string) ([]PortRange, error) {
	s := strings.TrimSpace(input)
	if s == "" {
		return nil, fmt.Errorf("empty range: expected one or more comma-separated 'start-end' pairs")
	}
	tokens := strings.Split(s, ",")
	out := make([]PortRange, 0, len(tokens))
	for _, tok := range tokens {
		tok = strings.TrimSpace(tok)
		if tok == "" {
			return nil, fmt.Errorf("invalid range token %q â€” expected `start-end` with 1 <= start <= end <= 65535", tok)
		}
		parts := strings.Split(tok, "-")
		if len(parts) != 2 {
			return nil, fmt.Errorf("invalid range token %q â€” expected `start-end` with 1 <= start <= end <= 65535", tok)
		}
		start, err := parsePortUint16(parts[0])
		if err != nil {
			return nil, fmt.Errorf("invalid range token %q: %w", tok, err)
		}
		end, err := parsePortUint16(parts[1])
		if err != nil {
			return nil, fmt.Errorf("invalid range token %q: %w", tok, err)
		}
		if start > end {
			return nil, fmt.Errorf("invalid port range %d-%d: start must not be greater than end", start, end)
		}
		out = append(out, PortRange{Start: start, End: end})
	}
	return out, nil
}

func parsePortUint16(s string) (uint16, error) {
	n, err := strconv.Atoi(strings.TrimSpace(s))
	if err != nil || n < 1 || n > 65535 {
		return 0, fmt.Errorf("invalid port %q (expected 1..65535)", s)
	}
	return uint16(n), nil
}

// LoadFromFile loads options from a TOML configuration file into dst.
func LoadFromFile(path string, dst *Options) error {
	data, err := os.ReadFile(path)
	if err != nil {
		return fmt.Errorf("read config %q: %w", path, err)
	}
	doc, err := toml.Parse(string(data))
	if err != nil {
		return fmt.Errorf("parse config %q: %w", path, err)
	}
	return applyDocument(doc, dst)
}

// FindDefaultConfigPath returns the first existing config file path in RustScan/GoScan order.
func FindDefaultConfigPath() string {
	var candidates []string
	if cfgDir, err := os.UserConfigDir(); err == nil && cfgDir != "" {
		candidates = append(candidates,
			filepath.Join(cfgDir, "goscan", "config.toml"),
			filepath.Join(cfgDir, "rustscan", "config.toml"),
			filepath.Join(cfgDir, ".goscan.toml"),
			filepath.Join(cfgDir, ".rustscan.toml"),
		)
	}
	if home, err := os.UserHomeDir(); err == nil && home != "" {
		candidates = append(candidates,
			filepath.Join(home, ".goscan.toml"),
			filepath.Join(home, ".rustscan.toml"),
		)
	}
	for _, p := range candidates {
		if info, err := os.Stat(p); err == nil && !info.IsDir() {
			return p
		}
	}
	return ""
}

func applyDocument(doc toml.Document, dst *Options) error {
	if v, ok := doc.GetStringSlice("addresses"); ok {
		dst.Addresses = append([]string(nil), v...)
	} else if s, ok := doc.GetString("addresses"); ok {
		dst.Addresses = splitCommaList(s)
	}

	if v, ok := doc.GetStringSlice("exclude_addresses"); ok {
		dst.ExcludeAddresses = append([]string(nil), v...)
	} else if s, ok := doc.GetString("exclude_addresses"); ok {
		dst.ExcludeAddresses = splitCommaList(s)
	}

	if tbl, ok := doc.GetTable("ports"); ok {
		var ports []string
		for k := range tbl {
			ports = append(ports, k)
		}
		dst.ConfigPorts = ports
		dst.Ports = ports
	} else if ints, ok := doc.GetIntSlice("ports"); ok {
		ports := make([]string, len(ints))
		for i, p := range ints {
			ports[i] = strconv.Itoa(p)
		}
		dst.ConfigPorts = ports
		dst.Ports = ports
	} else if strs, ok := doc.GetStringSlice("ports"); ok {
		dst.ConfigPorts = append([]string(nil), strs...)
		dst.Ports = append([]string(nil), strs...)
	} else if s, ok := doc.GetString("ports"); ok {
		ports := splitCommaList(s)
		dst.ConfigPorts = ports
		dst.Ports = ports
	}

	if rawRange, exists := doc["range"]; exists {
		ranges, text, err := parseConfigRange(rawRange)
		if err != nil {
			return err
		}
		dst.ConfigRanges = ranges
		dst.Range = text
	}

	if ints, ok := doc.GetIntSlice("exclude_ports"); ok {
		ports := make([]string, len(ints))
		for i, p := range ints {
			ports[i] = strconv.Itoa(p)
		}
		dst.ExcludePorts = ports
	} else if strs, ok := doc.GetStringSlice("exclude_ports"); ok {
		dst.ExcludePorts = append([]string(nil), strs...)
	} else if s, ok := doc.GetString("exclude_ports"); ok {
		dst.ExcludePorts = splitCommaList(s)
	}

	if b, ok := doc.GetBool("accessible"); ok {
		dst.Accessible = b
	}
	if b, ok := doc.GetBool("greppable"); ok {
		dst.Greppable = b
	}
	if b, ok := doc.GetBool("no_banner"); ok {
		dst.NoBanner = b
	}
	if b, ok := doc.GetBool("no_nmap"); ok {
		dst.NoNmap = b
	}
	if b, ok := doc.GetBool("top"); ok {
		dst.Top = b
	}
	if b, ok := doc.GetBool("udp"); ok {
		dst.UDP = b
	}
	if b, ok := doc.GetBool("closed"); ok {
		dst.Closed = b
	}
	if s, ok := doc.GetString("resolver"); ok {
		dst.Resolver = s
	}
	if n, ok := doc.GetInt("batch_size"); ok {
		dst.BatchSize = n
	}
	if n, ok := doc.GetInt("timeout"); ok {
		dst.Timeout = n
	}
	if n, ok := doc.GetInt("ulimit"); ok {
		v := n
		dst.Ulimit = &v
	}
	if n, ok := doc.GetInt("tries"); ok {
		dst.Tries = n
	}
	if n, ok := doc.GetInt("interval"); ok {
		dst.Interval = n
	}
	if s, ok := doc.GetString("scan_order"); ok {
		order, err := ParseScanOrder(s)
		if err != nil {
			return err
		}
		dst.ScanOrder = order
	}
	if s, ok := doc.GetString("scripts"); ok {
		mode, err := ParseScriptsMode(s)
		if err != nil {
			return err
		}
		dst.Scripts = mode
	}
	if cmd, ok := doc.GetStringSlice("command"); ok {
		dst.Command = append([]string(nil), cmd...)
	}

	return nil
}

func parseConfigRange(raw any) ([]PortRange, string, error) {
	switch v := raw.(type) {
	case string:
		ranges, err := ParseRanges(v)
		return ranges, v, err
	case map[string]any:
		startVal, ok1 := v["start"].(int)
		endVal, ok2 := v["end"].(int)
		if !ok1 || !ok2 {
			return nil, "", fmt.Errorf("invalid range table: expected integer start and end")
		}
		if startVal < 1 || endVal > 65535 || startVal > endVal {
			return nil, "", fmt.Errorf("invalid port range %d-%d", startVal, endVal)
		}
		pr := PortRange{Start: uint16(startVal), End: uint16(endVal)}
		return []PortRange{pr}, fmt.Sprintf("%d-%d", pr.Start, pr.End), nil
	case []any:
		if len(v) == 0 {
			return nil, "", fmt.Errorf("expected at least one port range")
		}
		ranges := make([]PortRange, 0, len(v))
		parts := make([]string, 0, len(v))
		for _, elem := range v {
			pair, ok := elem.([]any)
			if !ok || len(pair) != 2 {
				return nil, "", fmt.Errorf("invalid range pair %v", elem)
			}
			s, ok1 := pair[0].(int)
			e, ok2 := pair[1].(int)
			if !ok1 || !ok2 || s < 1 || e > 65535 || s > e {
				return nil, "", fmt.Errorf("invalid port range %v-%v", pair[0], pair[1])
			}
			pr := PortRange{Start: uint16(s), End: uint16(e)}
			ranges = append(ranges, pr)
			parts = append(parts, fmt.Sprintf("%d-%d", pr.Start, pr.End))
		}
		return ranges, strings.Join(parts, ","), nil
	default:
		return nil, "", fmt.Errorf("unsupported range type %T", raw)
	}
}

func splitCommaList(s string) []string {
	parts := strings.Split(s, ",")
	out := make([]string, 0, len(parts))
	for _, p := range parts {
		p = strings.TrimSpace(p)
		if p != "" {
			out = append(out, p)
		}
	}
	return out
}
