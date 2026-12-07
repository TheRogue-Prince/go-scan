# Go-Scan (`goscan`)

A faithful **Go replica of RustScan** focused on ultra-fast port discovery and seamless **Nmap** integration.

## Features (RustScan Parity)

- **High-Speed Batched Port Scanning**: Concurrent TCP & UDP port discovery bounded by `--batch-size`, `--timeout`, `--tries`, and `--interval`.
- **Exact Nmap Handoff**:
  - Default embedded script executes `nmap -vvv -p <ports> -<4|6> <ip>` automatically for every target with open ports.
  - Pass arbitrary Nmap flags after `--`: `goscan -a 127.0.0.1 -- -sC -sV -A`.
  - Pre-scan `PATH` check verifies `nmap` (or custom script binary) before starting the scan.
  - Skip Nmap with `--scripts none`, `--no-nmap`, or `-g` / `--greppable`.
- **Flexible Targeting (`-a` / `-x`)**: Supports IPv4, IPv6, CIDR subnets, hostnames, comma-delimited lists, and newline-delimited files, plus `--exclude-addresses` and `--resolver`.
- **Port Selection (`-p` / `-r` / `-T` / `-e` / `-s`)**: Specific ports, multi-ranges (`1-500,1000-2500`), Nmap Top 1000 TCP/UDP ports (`--top`), port exclusions (`--exclude-ports`), and `Serial` / `Random` scan order.
- **RustScan Scripting Engine (`--scripts`)**: Supports `none`, `default`, and `custom` modes reading `~/.goscan_scripts.toml` or `~/.rustscan_scripts.toml` and `#key = value` script headers with `{{script}}`, `{{ip}}`, `{{port}}`, and `{{ipversion}}` templates.
- **TOML Configuration**: Reads `~/.config/goscan/config.toml`, `~/.config/rustscan/config.toml`, `~/.goscan.toml`, or `~/.rustscan.toml` (or `-c <path>`, disabled with `-n`).
- **UX & Accessibility**: `--no-banner`, `--accessible`, `--greppable`, `--closed`, and Unix `--ulimit` adjustment.

## Install / Build

```sh
go install github.com/TheRogue-Prince/go-scan@latest
```

Or build from source:

```sh
go build -o goscan .
```

On Windows:

```powershell
go build -o goscan.exe .
```

## Examples

```sh
# Scan all ports on 127.0.0.1 and hand open ports off to Nmap with -sC -sV
goscan -a 127.0.0.1 -- -sC -sV

# Scan top 1000 ports with custom batch size and Nmap script expression
goscan -a 192.168.1.0/24 --top -b 2000 -- --script "(vuln and safe)"

# Greppable output only (no banner, no Nmap)
goscan -a 127.0.0.1 -r 1-1000 -g

# UDP scan
goscan -a 127.0.0.1 --udp -p 53,123,161 -- -sU -sV
```
