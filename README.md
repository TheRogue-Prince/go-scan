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

### Linux (with Go installed)

```sh
go install github.com/TheRogue-Prince/go-scan@latest
```

Or clone and install system-wide:

```sh
git clone https://github.com/TheRogue-Prince/go-scan.git
cd go-scan
go test ./...
go build -o goscan .
sudo mv goscan /usr/local/bin/goscan
```

### Linux (without Go installed — cross-compile from Windows)

`goscan` compiles to a standalone binary with zero runtime dependencies. Cross-compile from Windows and copy it to your Linux host:

```powershell
$env:GOOS = "linux"; $env:GOARCH = "amd64"; go build -o goscan-linux-amd64 .
# For ARM64 (e.g. Raspberry Pi / ARM VPS):
$env:GOOS = "linux"; $env:GOARCH = "arm64"; go build -o goscan-linux-arm64 .
```

Then on the Linux host:

```sh
chmod +x goscan-linux-amd64
sudo mv goscan-linux-amd64 /usr/local/bin/goscan
```

### Linux Runtime Notes

- **Install Nmap:** `sudo apt install nmap` (Debian/Ubuntu/Kali), `sudo pacman -S nmap` (Arch), or `sudo dnf install nmap` (Fedora/RHEL).
- **Privileges:** Port discovery runs unprivileged (`goscan -a <target> -- -sC -sV`). Use `sudo goscan ...` only when passing privileged Nmap flags such as `-- -sS` or `-- -sU`.
- **File Descriptor Limit (`--ulimit`):** On Linux/macOS, `-u <limit>` (e.g. `goscan -u 5000 -b 4500 -a <target>`) raises the soft `RLIMIT_NOFILE` limit up to the OS hard limit and automatically scales batch size if the OS limit is lower than `-b`.

### Windows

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
