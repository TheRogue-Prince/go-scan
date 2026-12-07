package main

import (
	"context"
	"fmt"
	"io"
	"os"
	"os/exec"
	"os/signal"
	"strings"
	"sync"

	"github.com/TheRogue-Prince/go-scan/internal/cli"
	"github.com/TheRogue-Prince/go-scan/internal/config"
	"github.com/TheRogue-Prince/go-scan/internal/output"
	"github.com/TheRogue-Prince/go-scan/internal/ports"
	"github.com/TheRogue-Prince/go-scan/internal/scanner"
	"github.com/TheRogue-Prince/go-scan/internal/scripts"
	"github.com/TheRogue-Prince/go-scan/internal/targets"
)

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()

	code := run(ctx, os.Args[1:], os.Stdout, os.Stderr, scripts.DefaultRunner, exec.LookPath)
	os.Exit(code)
}

func run(ctx context.Context, args []string, stdout, stderr io.Writer, runner scripts.Runner, lookPath func(string) (string, error)) int {
	opts, err := cli.ParseArgs(args)
	if err != nil {
		fmt.Fprintf(stderr, "error: %v\n", err)
		return 2
	}

	if opts.Help {
		fmt.Fprint(stdout, cli.HelpText())
		return 0
	}
	if opts.Version {
		fmt.Fprintf(stdout, "goscan %s\n", config.Version)
		return 0
	}

	effectiveScripts := opts.Scripts
	if opts.NoNmap || opts.Greppable {
		effectiveScripts = config.ScriptsNone
	}

	printer := &output.Printer{
		Out:        stdout,
		Err:        stderr,
		Greppable:  opts.Greppable,
		Accessible: opts.Accessible,
	}

	scriptsToRun, err := scripts.InitScriptsWithLookPath(effectiveScripts, lookPath)
	if err != nil {
		printer.Warning(fmt.Sprintf("Initiating scripts failed!\n%v", err))
		return 1
	}

	printer.PrintOpening(opts)

	resolverCfg, err := targets.ParseResolvers(opts.Resolver)
	if err != nil {
		printer.Warning(fmt.Sprintf("Resolver error: %v", err))
		return 1
	}

	resolvedTargets, err := targets.Resolve(ctx, opts.Addresses, opts.ExcludeAddresses, resolverCfg)
	if err != nil {
		printer.Warning(fmt.Sprintf("No IPs could be resolved, aborting scan: %v", err))
		return 1
	}

	portList, err := ports.Resolve(opts)
	if err != nil {
		printer.Warning(fmt.Sprintf("Invalid port configuration: %v", err))
		return 1
	}

	batchSize, ulimitHint := scanner.EffectiveBatchSize(opts)
	if ulimitHint != "" {
		printer.Warning(ulimitHint)
	}

	sc := scanner.New(resolvedTargets, portList, opts, batchSize)
	var outMu sync.Mutex
	sc.OnOpen = func(t targets.Target, port uint16) {
		outMu.Lock()
		defer outMu.Unlock()
		printer.OpenPort(t, port)
	}

	summary := sc.Run(ctx)

	if warn := output.NoOpenPortsWarning(resolvedTargets, summary.OpenByIP, summary.ClosedByIP, batchSize); warn != "" {
		printer.Warning(warn)
	}

	exitCode := 0
	for _, t := range summary.TargetOrder {
		openPorts := summary.OpenByIP[t.IP]
		if len(openPorts) == 0 {
			continue
		}

		if opts.Greppable || effectiveScripts == config.ScriptsNone {
			printer.GreppableLine(t.IP, openPorts)
			continue
		}

		printer.Detail("Starting Script(s)")
		for _, sf := range scriptsToRun {
			scExec := scripts.Script{
				File:      sf,
				IP:        t.IP,
				OpenPorts: openPorts,
				ExtraArgs: opts.Command,
			}
			rc, err := scExec.Render()
			if err != nil {
				printer.Warning(fmt.Sprintf("Error %v", err))
				exitCode = 1
				continue
			}
			if len(opts.Command) > 0 || !opts.Greppable {
				printer.Output(fmt.Sprintf(
					"Running script %q on ip %s\nDepending on the complexity of the script, results may take some time to appear.",
					rc.Display, t.IP,
				))
			}
			res, err := scExec.Run(ctx, runner)
			if err != nil {
				printer.Warning(fmt.Sprintf("Error %v", err))
				exitCode = 1
				continue
			}
			if strings.TrimSpace(res) != "" {
				printer.Detail(strings.TrimRight(res, "\r\n"))
			}
		}
	}

	if opts.Closed && len(summary.ClosedByIP) > 0 {
		fmt.Fprintln(stdout, "closed ports:")
		for _, t := range summary.TargetOrder {
			if closedPorts := summary.ClosedByIP[t.IP]; len(closedPorts) > 0 {
				printer.GreppableLine(t.IP, closedPorts)
			}
		}
	}

	return exitCode
}
