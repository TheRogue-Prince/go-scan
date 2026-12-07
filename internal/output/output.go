package output

import (
	"fmt"
	"io"
	"math/rand"
	"net/netip"
	"os"
	"strings"

	"github.com/TheRogue-Prince/go-scan/internal/config"
	"github.com/TheRogue-Prince/go-scan/internal/targets"
)

const (
	ansiReset  = "\033[0m"
	ansiBold   = "\033[1m"
	ansiGreen  = "\033[32m"
	ansiYellow = "\033[33m"
	ansiBlue   = "\033[34m"
	ansiPurple = "\033[35m"
	ansiRed    = "\033[31m"
)

var funnyQuotes = []string{
	"The Modern Day Port Scanner.",
	"Nmap? Go-Scan found the ports before you finished blinking.",
	"Wait, it's all TCP sockets? Always has been.",
	"Please do not scan infrastructure you do not own.",
	"Fast as RustScan, built in Go.",
}

// Printer formats Go-Scan output matching RustScan's CLI UX and accessibility flags.
type Printer struct {
	Out        io.Writer
	Err        io.Writer
	Greppable  bool
	Accessible bool
}

// PrintOpening prints the Go-Scan ASCII banner and config summary.
func (p *Printer) PrintOpening(opts config.Options) {
	if p.Greppable || p.Accessible || opts.NoBanner {
		return
	}
	banner := `.----.  .----.       .----. .---.  .--.  .-. .-.
| {}  }/  {}  \ ___ { {__  /  ___}/ {} \ |  ` + "`" + `| |
| .--' \      /|___|.-._} }\     }/  /\  \| |\  |
` + "`" + `-'     ` + "`" + `----'      ` + "`" + `----'  ` + "`" + `---' ` + "`" + `-'  ` + "`" + `-'` + "`" + `-' ` + "`" + `-'
The Modern Day Port Scanner (Go-Scan).`

	info := `________________________________________
: RustScan Exact Replica in Go         :
: Feeds open ports directly into Nmap  :
 --------------------------------------`

	fmt.Fprintln(p.Out, p.color(ansiGreen+ansiBold, banner))
	fmt.Fprintln(p.Out, p.color(ansiYellow+ansiBold, info))
	fmt.Fprintln(p.Out, p.color(ansiPurple, funnyQuotes[rand.Intn(len(funnyQuotes))]))

	if cfg := opts.ConfigPath; cfg != "" {
		p.Detail(fmt.Sprintf("The config file is expected to be at %s", cfg))
	} else if def := config.FindDefaultConfigPath(); def != "" && !opts.NoConfig {
		p.Detail(fmt.Sprintf("The config file is loaded from %s", def))
	}
}

// OpenPort prints a discovered open port line matching RustScan.
func (p *Printer) OpenPort(t targets.Target, port uint16) {
	if p.Greppable {
		return
	}
	if p.Accessible {
		fmt.Fprintf(p.Out, "Open %s:%d\n", t.IP, port)
		return
	}
	fmt.Fprintf(p.Out, "Open %s\n", p.color(ansiPurple+ansiBold, fmt.Sprintf("%s:%d", t.IP, port)))
}

// Detail prints a `[~]` informational line (suppressed in greppable mode).
func (p *Printer) Detail(msg string) {
	if p.Greppable {
		return
	}
	if p.Accessible {
		fmt.Fprintln(p.Out, msg)
		return
	}
	fmt.Fprintf(p.Out, "%s %s\n", p.color(ansiBlue+ansiBold, "[~]"), msg)
}

// Output prints a `[>]` script execution line (suppressed in greppable mode).
func (p *Printer) Output(msg string) {
	if p.Greppable {
		return
	}
	if p.Accessible {
		fmt.Fprintln(p.Out, msg)
		return
	}
	fmt.Fprintf(p.Out, "%s %s\n", p.color(ansiGreen+ansiBold, "[>]"), msg)
}

// Warning prints a `[!]` warning line (suppressed in greppable mode).
func (p *Printer) Warning(msg string) {
	if p.Greppable {
		return
	}
	if p.Accessible {
		fmt.Fprintln(p.Err, msg)
		return
	}
	fmt.Fprintf(p.Err, "%s %s\n", p.color(ansiRed+ansiBold, "[!]"), msg)
}

// GreppableLine prints `<ip> -> [<comma-separated-ports>]`.
func (p *Printer) GreppableLine(ip netip.Addr, ports []uint16) {
	parts := make([]string, len(ports))
	for i, port := range ports {
		parts[i] = fmt.Sprintf("%d", port)
	}
	fmt.Fprintf(p.Out, "%s -> [%s]\n", ip, strings.Join(parts, ","))
}

// NoOpenPortsWarning returns RustScan's diagnostic message when nothing answered.
func NoOpenPortsWarning(tgts []targets.Target, openByIP, closedByIP map[netip.Addr][]uint16, batchSize int) string {
	if len(openByIP) > 0 || len(closedByIP) > 0 {
		return ""
	}
	targetDesc := fmt.Sprintf("on any of the %d addresses", len(tgts))
	if len(tgts) == 1 {
		targetDesc = fmt.Sprintf("for %s", tgts[0].IP)
	}
	return fmt.Sprintf(
		"Looks like I didn't find any open ports %s. This is usually caused by a high batch size.\n"+
			"*I used %d batch size, consider lowering it with 'goscan -b <batch_size> -a <ip address>' or a comfortable number for your system.\n"+
			"Alternatively, increase the timeout if your ping is high. 'goscan -t 2000' for 2000 milliseconds (2s) timeout.",
		targetDesc, batchSize,
	)
}

func (p *Printer) color(code, s string) string {
	if p.Accessible || p.Greppable || !isTerminal(p.Out) {
		return s
	}
	return code + s + ansiReset
}

func isTerminal(w io.Writer) bool {
	f, ok := w.(*os.File)
	if !ok {
		return false
	}
	info, err := f.Stat()
	if err != nil {
		return false
	}
	return info.Mode()&os.ModeCharDevice != 0
}
