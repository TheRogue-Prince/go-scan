package ports

import (
	"fmt"
	"math/rand"
	"sort"
	"strconv"
	"strings"

	"github.com/TheRogue-Prince/go-scan/internal/config"
)

// Resolve builds the final ordered list of ports to scan from the CLI/config options.
func Resolve(opts config.Options) ([]uint16, error) {
	var raw []uint16

	switch {
	case opts.Top && len(opts.ConfigPorts) > 0 && len(opts.Ports) == len(opts.ConfigPorts):
		var err error
		raw, err = parsePortSpecs(opts.ConfigPorts)
		if err != nil {
			return nil, err
		}
	case opts.Top:
		if opts.UDP {
			raw = append([]uint16(nil), topUDP1000...)
		} else {
			raw = append([]uint16(nil), topTCP1000...)
		}
	case len(opts.Ports) > 0:
		var err error
		raw, err = parsePortSpecs(opts.Ports)
		if err != nil {
			return nil, err
		}
	case opts.Range != "":
		ranges, err := config.ParseRanges(opts.Range)
		if err != nil {
			return nil, err
		}
		for _, r := range ranges {
			for p := int(r.Start); p <= int(r.End); p++ {
				raw = append(raw, uint16(p))
			}
		}
	default:
		raw = make([]uint16, 65535)
		for p := 1; p <= 65535; p++ {
			raw[p-1] = uint16(p)
		}
	}

	excluded := make(map[uint16]struct{})
	if len(opts.ExcludePorts) > 0 {
		exList, err := parsePortSpecs(opts.ExcludePorts)
		if err != nil {
			return nil, fmt.Errorf("exclude-ports: %w", err)
		}
		for _, p := range exList {
			excluded[p] = struct{}{}
		}
	}

	seen := make(map[uint16]struct{}, len(raw))
	out := make([]uint16, 0, len(raw))
	for _, p := range raw {
		if _, ex := excluded[p]; ex {
			continue
		}
		if _, dup := seen[p]; dup {
			continue
		}
		seen[p] = struct{}{}
		out = append(out, p)
	}

	if len(out) == 0 {
		return nil, fmt.Errorf("no ports remaining after applying exclusions")
	}

	if opts.ScanOrder == config.ScanOrderRandom {
		rand.Shuffle(len(out), func(i, j int) {
			out[i], out[j] = out[j], out[i]
		})
	} else {
		sort.Slice(out, func(i, j int) bool { return out[i] < out[j] })
	}

	return out, nil
}

func parsePortSpecs(specs []string) ([]uint16, error) {
	var out []uint16
	for _, spec := range specs {
		for _, tok := range strings.Split(spec, ",") {
			tok = strings.TrimSpace(tok)
			if tok == "" {
				continue
			}
			if tok == "-" || strings.EqualFold(tok, "all") {
				for p := 1; p <= 65535; p++ {
					out = append(out, uint16(p))
				}
				continue
			}
			if strings.Contains(tok, "-") {
				ranges, err := config.ParseRanges(tok)
				if err != nil {
					return nil, err
				}
				for _, r := range ranges {
					for p := int(r.Start); p <= int(r.End); p++ {
						out = append(out, uint16(p))
					}
				}
				continue
			}
			p, err := parsePortNumber(tok)
			if err != nil {
				return nil, err
			}
			out = append(out, p)
		}
	}
	return out, nil
}

func parsePortNumber(s string) (uint16, error) {
	n, err := strconv.Atoi(strings.TrimSpace(s))
	if err != nil || n < 1 || n > 65535 {
		return 0, fmt.Errorf("invalid port %q (must be 1..65535)", s)
	}
	return uint16(n), nil
}

// TopPorts returns a copy of the Nmap top 1000 TCP (or UDP) ports list.
func TopPorts(udp bool) []uint16 {
	if udp {
		return append([]uint16(nil), topUDP1000...)
	}
	return append([]uint16(nil), topTCP1000...)
}
