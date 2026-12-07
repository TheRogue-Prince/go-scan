package cli

import (
	"fmt"
	"strconv"
	"strings"

	"github.com/TheRogue-Prince/go-scan/internal/config"
)

// ParseArgs parses RustScan-compatible CLI arguments and merges them with any
// loaded TOML configuration file (unless --no-config is passed).
func ParseArgs(args []string) (config.Options, error) {
	cliOpts, explicit, err := parseRawFlags(args)
	if err != nil {
		return config.Options{}, err
	}

	if cliOpts.Help || cliOpts.Version {
		return cliOpts, nil
	}

	merged := config.DefaultOptions()

	if !cliOpts.NoConfig {
		cfgPath := cliOpts.ConfigPath
		if cfgPath != "" {
			if err := config.LoadFromFile(cfgPath, &merged); err != nil {
				return config.Options{}, err
			}
		} else if defaultPath := config.FindDefaultConfigPath(); defaultPath != "" {
			if err := config.LoadFromFile(defaultPath, &merged); err != nil {
				return config.Options{}, err
			}
		}
	}

	applyExplicitOverrides(&merged, &cliOpts, explicit)

	if err := merged.ValidatePlatform(); err != nil {
		return config.Options{}, err
	}

	// RustScan clamps tries == 0 to 1.
	if merged.Tries <= 0 {
		merged.Tries = 1
	}
	if merged.BatchSize <= 0 {
		return config.Options{}, fmt.Errorf("batch-size must be greater than 0")
	}
	if merged.Timeout <= 0 {
		return config.Options{}, fmt.Errorf("timeout must be greater than 0")
	}
	if merged.Interval < 0 {
		return config.Options{}, fmt.Errorf("interval must be >= 0")
	}
	if merged.Range != "" {
		if _, err := config.ParseRanges(merged.Range); err != nil {
			return config.Options{}, err
		}
	}
	if explicit["ports"] && explicit["range"] {
		return config.Options{}, fmt.Errorf("--ports cannot be used together with --range")
	}

	return merged, nil
}

func parseRawFlags(args []string) (config.Options, map[string]bool, error) {
	opts := config.DefaultOptions()
	explicit := make(map[string]bool)

	for i := 0; i < len(args); i++ {
		arg := args[i]

		if arg == "--" {
			if i+1 < len(args) {
				opts.Command = append([]string(nil), args[i+1:]...)
			} else {
				opts.Command = []string{}
			}
			explicit["command"] = true
			break
		}

		// Handle --flag=value syntax.
		if strings.HasPrefix(arg, "--") && strings.Contains(arg, "=") {
			parts := strings.SplitN(arg, "=", 2)
			flagName, val := parts[0], parts[1]
			if err := applyValueFlag(flagName, val, &opts, explicit); err != nil {
				return opts, explicit, err
			}
			continue
		}

		switch arg {
		case "-h", "--help":
			opts.Help = true
			return opts, explicit, nil
		case "-V", "--version":
			opts.Version = true
			return opts, explicit, nil
		case "-n", "--no-config":
			opts.NoConfig = true
			explicit["no_config"] = true
		case "--no-banner":
			opts.NoBanner = true
			explicit["no_banner"] = true
		case "-g", "--greppable":
			opts.Greppable = true
			explicit["greppable"] = true
		case "--accessible":
			opts.Accessible = true
			explicit["accessible"] = true
		case "-T", "--top":
			opts.Top = true
			explicit["top"] = true
		case "--udp":
			opts.UDP = true
			explicit["udp"] = true
		case "--closed":
			opts.Closed = true
			explicit["closed"] = true
		case "--no-nmap":
			opts.NoNmap = true
			explicit["no_nmap"] = true
		case "-a", "--addresses",
			"-x", "--exclude-addresses",
			"-p", "--ports",
			"-r", "--range",
			"-e", "--exclude-ports",
			"-c", "--config-path",
			"--resolver",
			"-b", "--batch-size",
			"-t", "--timeout",
			"-u", "--ulimit",
			"--tries",
			"--interval",
			"-s", "--scan-order",
			"--scripts":
			if i+1 >= len(args) || args[i+1] == "--" {
				return opts, explicit, fmt.Errorf("option %s requires a value", arg)
			}
			i++
			if err := applyValueFlag(arg, args[i], &opts, explicit); err != nil {
				return opts, explicit, err
			}
		default:
			if strings.HasPrefix(arg, "-") {
				// Support compact short-flag-with-value like -p80,443 or -b1000 or -a127.0.0.1
				if len(arg) > 2 && arg[1] != '-' {
					short := arg[:2]
					rest := arg[2:]
					if isShortValueFlag(short) {
						if err := applyValueFlag(short, rest, &opts, explicit); err != nil {
							return opts, explicit, err
						}
						continue
					}
				}
				return opts, explicit, fmt.Errorf("unknown option %q (use --help for usage)", arg)
			}
			// Positional addresses (convenience parity when users omit -a).
			opts.Addresses = append(opts.Addresses, splitNonEmptyComma(arg)...)
			explicit["addresses"] = true
		}
	}

	return opts, explicit, nil
}

func isShortValueFlag(short string) bool {
	switch short {
	case "-a", "-x", "-p", "-r", "-e", "-c", "-b", "-t", "-u", "-s":
		return true
	default:
		return false
	}
}

func applyValueFlag(flagName, val string, opts *config.Options, explicit map[string]bool) error {
	switch flagName {
	case "-a", "--addresses":
		opts.Addresses = append(opts.Addresses, splitNonEmptyComma(val)...)
		explicit["addresses"] = true
	case "-x", "--exclude-addresses":
		opts.ExcludeAddresses = append(opts.ExcludeAddresses, splitNonEmptyComma(val)...)
		explicit["exclude_addresses"] = true
	case "-p", "--ports":
		opts.Ports = append(opts.Ports, splitNonEmptyComma(val)...)
		explicit["ports"] = true
	case "-r", "--range":
		if _, err := config.ParseRanges(val); err != nil {
			return err
		}
		opts.Range = val
		explicit["range"] = true
	case "-e", "--exclude-ports":
		opts.ExcludePorts = append(opts.ExcludePorts, splitNonEmptyComma(val)...)
		explicit["exclude_ports"] = true
	case "-c", "--config-path":
		opts.ConfigPath = val
		explicit["config_path"] = true
	case "--resolver":
		opts.Resolver = val
		explicit["resolver"] = true
	case "-b", "--batch-size":
		n, err := strconv.Atoi(val)
		if err != nil {
			return fmt.Errorf("invalid batch-size %q: %w", val, err)
		}
		opts.BatchSize = n
		explicit["batch_size"] = true
	case "-t", "--timeout":
		n, err := strconv.Atoi(val)
		if err != nil {
			return fmt.Errorf("invalid timeout %q: %w", val, err)
		}
		opts.Timeout = n
		explicit["timeout"] = true
	case "-u", "--ulimit":
		n, err := strconv.Atoi(val)
		if err != nil {
			return fmt.Errorf("invalid ulimit %q: %w", val, err)
		}
		opts.Ulimit = &n
		explicit["ulimit"] = true
	case "--tries":
		n, err := strconv.Atoi(val)
		if err != nil {
			return fmt.Errorf("invalid tries %q: %w", val, err)
		}
		opts.Tries = n
		explicit["tries"] = true
	case "--interval":
		n, err := strconv.Atoi(val)
		if err != nil {
			return fmt.Errorf("invalid interval %q: %w", val, err)
		}
		opts.Interval = n
		explicit["interval"] = true
	case "-s", "--scan-order":
		order, err := config.ParseScanOrder(val)
		if err != nil {
			return err
		}
		opts.ScanOrder = order
		explicit["scan_order"] = true
	case "--scripts":
		mode, err := config.ParseScriptsMode(val)
		if err != nil {
			return err
		}
		opts.Scripts = mode
		explicit["scripts"] = true
	default:
		return fmt.Errorf("unknown option %q (use --help for usage)", flagName)
	}
	return nil
}

func applyExplicitOverrides(dst, src *config.Options, explicit map[string]bool) {
	if explicit["addresses"] {
		dst.Addresses = src.Addresses
	}
	if explicit["exclude_addresses"] {
		dst.ExcludeAddresses = src.ExcludeAddresses
	}
	if explicit["ports"] {
		dst.Ports = src.Ports
	}
	if explicit["range"] {
		dst.Range = src.Range
		dst.ConfigRanges = nil
	}
	if explicit["exclude_ports"] {
		dst.ExcludePorts = src.ExcludePorts
	}
	if explicit["no_config"] {
		dst.NoConfig = src.NoConfig
	}
	if explicit["no_banner"] {
		dst.NoBanner = src.NoBanner
	}
	if explicit["config_path"] {
		dst.ConfigPath = src.ConfigPath
	}
	if explicit["greppable"] {
		dst.Greppable = src.Greppable
	}
	if explicit["accessible"] {
		dst.Accessible = src.Accessible
	}
	if explicit["resolver"] {
		dst.Resolver = src.Resolver
	}
	if explicit["batch_size"] {
		dst.BatchSize = src.BatchSize
	}
	if explicit["timeout"] {
		dst.Timeout = src.Timeout
	}
	if explicit["ulimit"] {
		dst.Ulimit = src.Ulimit
	}
	if explicit["tries"] {
		dst.Tries = src.Tries
	}
	if explicit["interval"] {
		dst.Interval = src.Interval
	}
	if explicit["scan_order"] {
		dst.ScanOrder = src.ScanOrder
	}
	if explicit["scripts"] {
		dst.Scripts = src.Scripts
	}
	if explicit["top"] {
		dst.Top = src.Top
	}
	if explicit["udp"] {
		dst.UDP = src.UDP
	}
	if explicit["closed"] {
		dst.Closed = src.Closed
	}
	if explicit["no_nmap"] {
		dst.NoNmap = src.NoNmap
	}
	if explicit["command"] {
		dst.Command = src.Command
	}
}

func splitNonEmptyComma(s string) []string {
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

// HelpText returns the RustScan-matching help message.
func HelpText() string {
	return fmt.Sprintf(`goscan %s
The Modern Port Scanner in Go (RustScan replica for Nmap).
WARNING Do not use this program against sensitive infrastructure since the specified server may not be able to handle this many socket connections at once.

USAGE:
    goscan [OPTIONS] [-- <COMMAND>...]

OPTIONS:
    -a, --addresses <ADDRESSES>               A comma-delimited list or newline-delimited file of separated CIDRs, IPs, or hosts to be scanned
    -p, --ports <PORTS>                       A list of comma separated ports to be scanned. Example: 80,443,8080
    -r, --range <RANGE>                       Ranges of ports as comma-separated start-end pairs. Example: 1-500,1000-2500
    -e, --exclude-ports <EXCLUDE_PORTS>       A list of comma separated ports to be excluded from scanning. Example: 80,443,8080
    -x, --exclude-addresses <EXCLUDE_ADDRS>   A list of comma separated CIDRs, IPs, or hosts to be excluded from scanning
    -n, --no-config                           Whether to ignore the configuration file or not
        --no-banner                           Hide the banner
    -c, --config-path <CONFIG_PATH>           Custom path to config file
    -g, --greppable                           Greppable mode. Only output the ports. No Nmap. Useful for grep or outputting to a file
        --accessible                          Accessible mode. Turns off features which negatively affect screen readers
        --resolver <RESOLVER>                 A comma-delimited list or file of DNS resolvers
    -b, --batch-size <BATCH_SIZE>             The batch size for port scanning, it increases or slows the speed of scanning. Depends on the open file limit of your OS [default: 4500]
    -t, --timeout <TIMEOUT>                   The timeout in milliseconds before a port is assumed to be closed [default: 1500]
    -u, --ulimit <ULIMIT>                     Automatically increases the Unix file-descriptor limit
        --tries <TRIES>                       The number of tries before a port is assumed to be closed. If set to 0, goscan will correct it to 1 [default: 1]
        --interval <MS>                       Milliseconds to wait after scanning a port before scanning the next one [default: 0]
    -s, --scan-order <SCAN_ORDER>             The order of scanning to be performed. Options: "Serial", "Random" [default: Serial]
        --scripts <SCRIPTS>                   Level of scripting required for the run. Options: "none", "default", "custom" [default: default]
    -T, --top                                 Use the top 1000 ports
        --udp                                 UDP scanning mode, finds UDP ports that send back responses
        --closed                              Also list TCP ports that actively refused the connection (closed)
        --no-nmap                             Disable automatic Nmap execution after port discovery
    -h, --help                                Prints help information
    -V, --version                             Prints version information

ARGS:
    <COMMAND>...    The Script arguments to run.
                    To use the argument -A, end Go-Scan's args with '-- -A'.
                    Example: 'goscan -t 1500 -a 127.0.0.1 -- -A -sC'.
                    This command adds -vvv -p $PORTS -4/-6 automatically to nmap.
`, config.Version)
}
