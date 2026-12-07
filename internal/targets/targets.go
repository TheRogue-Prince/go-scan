package targets

import (
	"context"
	"fmt"
	"math/rand"
	"net"
	"net/netip"
	"os"
	"strings"
	"time"
)

// Target represents a resolved scan target IP along with its original input label.
type Target struct {
	IP       netip.Addr
	Original string
}

// IsIPv6 reports whether the target address is IPv6.
func (t Target) IsIPv6() bool {
	return t.IP.Is6() && !t.IP.Is4In6()
}

// ResolverConfig configures optional custom DNS resolvers.
type ResolverConfig struct {
	Servers []string
	Timeout time.Duration
}

// ParseResolvers parses a comma-delimited list or file path of DNS resolvers.
func ParseResolvers(spec string) (ResolverConfig, error) {
	spec = strings.TrimSpace(spec)
	if spec == "" {
		return ResolverConfig{}, nil
	}
	tokens, err := expandInputTokens([]string{spec})
	if err != nil {
		return ResolverConfig{}, err
	}
	servers := make([]string, 0, len(tokens))
	for _, tok := range tokens {
		tok = strings.TrimSpace(tok)
		if tok == "" {
			continue
		}
		if _, _, err := net.SplitHostPort(tok); err != nil {
			tok = net.JoinHostPort(tok, "53")
		}
		servers = append(servers, tok)
	}
	return ResolverConfig{
		Servers: servers,
		Timeout: 5 * time.Second,
	}, nil
}

// Resolve resolves target address inputs (IPs, CIDRs, hostnames, or files)
// and removes any targets matching excludeInputs.
func Resolve(ctx context.Context, inputs, excludeInputs []string, resolverCfg ResolverConfig) ([]Target, error) {
	if len(inputs) == 0 {
		return nil, fmt.Errorf("no target addresses provided (use -a <ADDRESSES>)")
	}

	excludedSet := make(map[netip.Addr]struct{})
	if len(excludeInputs) > 0 {
		excludedTargets, err := expandAll(ctx, excludeInputs, resolverCfg)
		if err != nil {
			return nil, fmt.Errorf("resolve excluded addresses: %w", err)
		}
		for _, t := range excludedTargets {
			excludedSet[t.IP] = struct{}{}
		}
	}

	resolved, err := expandAll(ctx, inputs, resolverCfg)
	if err != nil {
		return nil, err
	}

	seen := make(map[netip.Addr]struct{}, len(resolved))
	out := make([]Target, 0, len(resolved))
	for _, t := range resolved {
		if _, excluded := excludedSet[t.IP]; excluded {
			continue
		}
		if _, dup := seen[t.IP]; dup {
			continue
		}
		seen[t.IP] = struct{}{}
		out = append(out, t)
	}

	if len(out) == 0 {
		return nil, fmt.Errorf("no scannable targets resolved")
	}
	return out, nil
}

func expandAll(ctx context.Context, rawInputs []string, resolverCfg ResolverConfig) ([]Target, error) {
	tokens, err := expandInputTokens(rawInputs)
	if err != nil {
		return nil, err
	}

	var out []Target
	for _, tok := range tokens {
		expanded, err := expandToken(ctx, tok, resolverCfg)
		if err != nil {
			return nil, err
		}
		out = append(out, expanded...)
	}
	return out, nil
}

func expandInputTokens(rawInputs []string) ([]string, error) {
	var tokens []string
	for _, raw := range rawInputs {
		raw = strings.TrimSpace(raw)
		if raw == "" {
			continue
		}
		// Check if the token is a path to an existing file.
		if info, err := os.Stat(raw); err == nil && !info.IsDir() {
			content, err := os.ReadFile(raw)
			if err != nil {
				return nil, fmt.Errorf("read target file %q: %w", raw, err)
			}
			for _, line := range strings.Split(strings.ReplaceAll(string(content), "\r\n", "\n"), "\n") {
				line = strings.TrimSpace(line)
				if line == "" || strings.HasPrefix(line, "#") {
					continue
				}
				for _, part := range strings.Split(line, ",") {
					part = strings.TrimSpace(part)
					if part != "" {
						tokens = append(tokens, part)
					}
				}
			}
			continue
		}

		for _, part := range strings.Split(raw, ",") {
			part = strings.TrimSpace(part)
			if part != "" {
				tokens = append(tokens, part)
			}
		}
	}
	return tokens, nil
}

func expandToken(ctx context.Context, tok string, resolverCfg ResolverConfig) ([]Target, error) {
	// 1. Direct IP address.
	if addr, err := netip.ParseAddr(tok); err == nil {
		return []Target{{IP: addr.Unmap(), Original: tok}}, nil
	}

	// 2. CIDR prefix.
	if prefix, err := netip.ParsePrefix(tok); err == nil {
		return expandPrefix(prefix, tok)
	}

	// 3. Hostname lookup.
	addrs, err := lookupHost(ctx, tok, resolverCfg)
	if err != nil {
		return nil, fmt.Errorf("resolve host %q: %w", tok, err)
	}
	if len(addrs) == 0 {
		return nil, fmt.Errorf("host %q resolved to no addresses", tok)
	}
	out := make([]Target, 0, len(addrs))
	for _, addr := range addrs {
		out = append(out, Target{IP: addr.Unmap(), Original: tok})
	}
	return out, nil
}

const maxCIDRExpansion = 1 << 20 // guard against accidental /0 or huge IPv6 prefix OOM

func expandPrefix(prefix netip.Prefix, orig string) ([]Target, error) {
	prefix = prefix.Masked()
	addr := prefix.Addr()
	bits := addr.BitLen()
	hostBits := bits - prefix.Bits()
	if hostBits > 20 {
		return nil, fmt.Errorf("CIDR %q expands to more than %d addresses", orig, maxCIDRExpansion)
	}

	count := 1 << hostBits
	out := make([]Target, 0, count)
	for cur := addr; prefix.Contains(cur); cur = cur.Next() {
		out = append(out, Target{IP: cur.Unmap(), Original: orig})
		if len(out) >= maxCIDRExpansion {
			break
		}
	}
	return out, nil
}

func lookupHost(ctx context.Context, host string, resolverCfg ResolverConfig) ([]netip.Addr, error) {
	r := net.DefaultResolver
	if len(resolverCfg.Servers) > 0 {
		timeout := resolverCfg.Timeout
		if timeout <= 0 {
			timeout = 5 * time.Second
		}
		servers := resolverCfg.Servers
		r = &net.Resolver{
			PreferGo: true,
			Dial: func(ctx context.Context, network, _ string) (net.Conn, error) {
				d := net.Dialer{Timeout: timeout}
				srv := servers[rand.Intn(len(servers))]
				return d.DialContext(ctx, network, srv)
			},
		}
	}

	ips, err := r.LookupIPAddr(ctx, host)
	if err != nil {
		return nil, err
	}
	addrs := make([]netip.Addr, 0, len(ips))
	for _, ip := range ips {
		addr, ok := netip.AddrFromSlice(ip.IP)
		if !ok {
			continue
		}
		if ip.Zone != "" {
			addr = addr.WithZone(ip.Zone)
		}
		addrs = append(addrs, addr)
	}
	return addrs, nil
}
