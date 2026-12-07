package scripts

import (
	"bufio"
	"bytes"
	"context"
	"fmt"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"

	"github.com/TheRogue-Prince/go-scan/internal/config"
	"github.com/TheRogue-Prince/go-scan/internal/toml"
)

const defaultNmapTOML = `tags = ["core_approved", "RustScan", "default"]
developer = ["RustScan", "https://github.com/RustScan"]
ports_separator = ","
call_format = "nmap -vvv -p {{port}} -{{ipversion}} {{ip}}"
`

// ScriptFile represents a parsed script definition (built-in Nmap or custom script).
type ScriptFile struct {
	Path           string
	Tags           []string
	Developer      []string
	Port           string
	PortsSeparator string
	CallFormat     string
}

// ScriptConfig represents ~/.rustscan_scripts.toml / ~/.goscan_scripts.toml.
type ScriptConfig struct {
	Tags      []string
	Ports     []string
	Developer []string
	Directory string
}

// Script represents an instantiated script bound to a target IP and its open ports.
type Script struct {
	File      ScriptFile
	IP        netip.Addr
	OpenPorts []uint16
	ExtraArgs []string
}

// RenderedCommand describes the command and arguments ready to execute.
type RenderedCommand struct {
	Display string
	Program string
	Args    []string
	Shell   bool
}

// Runner executes a rendered command and returns combined/stdout output.
type Runner func(ctx context.Context, cmd RenderedCommand) (string, error)

// InitScripts loads the scripts to execute for the requested mode and verifies
// that required external binaries (such as nmap) are present in PATH.
func InitScripts(mode config.ScriptsMode, customHome ...string) ([]ScriptFile, error) {
	return InitScriptsWithLookPath(mode, exec.LookPath, customHome...)
}

// InitScriptsWithLookPath loads scripts and validates required binaries using lookPath.
func InitScriptsWithLookPath(mode config.ScriptsMode, lookPath func(string) (string, error), customHome ...string) ([]ScriptFile, error) {
	scripts, err := LoadScripts(mode, customHome...)
	if err != nil {
		return nil, err
	}
	if err := VerifyScriptPrograms(scripts, lookPath); err != nil {
		return nil, err
	}
	return scripts, nil
}

// LoadScripts loads scripts without performing PATH binary checks (useful for testing).
func LoadScripts(mode config.ScriptsMode, customHome ...string) ([]ScriptFile, error) {
	switch mode {
	case config.ScriptsNone:
		return nil, nil
	case config.ScriptsDefault:
		sf, err := parseScriptTOML(defaultNmapTOML, "")
		if err != nil {
			return nil, fmt.Errorf("parse built-in default script: %w", err)
		}
		return []ScriptFile{sf}, nil
	case config.ScriptsCustom:
		home := ""
		if len(customHome) > 0 && customHome[0] != "" {
			home = customHome[0]
		} else {
			var err error
			home, err = os.UserHomeDir()
			if err != nil || home == "" {
				return nil, fmt.Errorf("could not infer home directory for custom scripts")
			}
		}

		cfg, err := ReadScriptConfig(home)
		if err != nil {
			return nil, err
		}

		dir := cfg.Directory
		if dir == "" {
			for _, candidate := range []string{
				filepath.Join(home, ".goscan_scripts"),
				filepath.Join(home, ".rustscan_scripts"),
			} {
				if info, err := os.Stat(candidate); err == nil && info.IsDir() {
					dir = candidate
					break
				}
			}
			if dir == "" {
				dir = home
			}
		}

		paths, err := FindScripts(dir)
		if err != nil {
			return nil, err
		}
		parsed := ParseScripts(paths)
		if len(cfg.Tags) == 0 {
			return nil, nil
		}

		tagSet := make(map[string]struct{}, len(cfg.Tags))
		for _, t := range cfg.Tags {
			tagSet[t] = struct{}{}
		}

		var selected []ScriptFile
		for _, sf := range parsed {
			if len(sf.Tags) == 0 {
				continue
			}
			allMatch := true
			for _, t := range sf.Tags {
				if _, ok := tagSet[t]; !ok {
					allMatch = false
					break
				}
			}
			if allMatch {
				selected = append(selected, sf)
			}
		}
		return selected, nil
	default:
		return nil, fmt.Errorf("unknown scripts mode %q", mode)
	}
}

// ReadScriptConfig reads ~/.goscan_scripts.toml or ~/.rustscan_scripts.toml.
func ReadScriptConfig(home string) (ScriptConfig, error) {
	candidates := []string{
		filepath.Join(home, ".goscan_scripts.toml"),
		filepath.Join(home, ".rustscan_scripts.toml"),
	}
	var content []byte
	var readErr error
	found := false
	for _, p := range candidates {
		data, err := os.ReadFile(p)
		if err == nil {
			content = data
			found = true
			break
		}
		readErr = err
	}
	if !found {
		return ScriptConfig{}, fmt.Errorf("read script config (.goscan_scripts.toml / .rustscan_scripts.toml): %w", readErr)
	}
	doc, err := toml.Parse(string(content))
	if err != nil {
		return ScriptConfig{}, fmt.Errorf("parse script config: %w", err)
	}
	var cfg ScriptConfig
	if tags, ok := doc.GetStringSlice("tags"); ok {
		cfg.Tags = tags
	}
	if ports, ok := doc.GetStringSlice("ports"); ok {
		cfg.Ports = ports
	}
	if dev, ok := doc.GetStringSlice("developer"); ok {
		cfg.Developer = dev
	}
	if dir, ok := doc.GetString("directory"); ok {
		cfg.Directory = dir
	}
	return cfg, nil
}

// FindScripts lists all regular files in the scripts directory.
func FindScripts(dir string) ([]string, error) {
	info, err := os.Stat(dir)
	if err != nil || !info.IsDir() {
		return nil, fmt.Errorf("can't find scripts folder %q", dir)
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, fmt.Errorf("read scripts folder %q: %w", dir, err)
	}
	var files []string
	for _, e := range entries {
		if e.IsDir() {
			continue
		}
		files = append(files, filepath.Join(dir, e.Name()))
	}
	return files, nil
}

// ParseScripts parses script metadata headers from all candidate files.
func ParseScripts(paths []string) []ScriptFile {
	var out []ScriptFile
	for _, p := range paths {
		if sf, ok := ParseScriptFile(p); ok {
			out = append(out, sf)
		}
	}
	return out
}

// ParseScriptFile parses RustScan-style `#key = value` metadata lines from a script file.
// Line 1 (shebang) is skipped, and parsing stops at the first non-`#` line.
func ParseScriptFile(path string) (ScriptFile, bool) {
	f, err := os.Open(path)
	if err != nil {
		return ScriptFile{}, false
	}
	defer f.Close()

	scanner := bufio.NewScanner(f)
	var buf strings.Builder
	lineNum := 0
	for scanner.Scan() {
		lineNum++
		line := scanner.Text()
		if lineNum == 1 {
			continue
		}
		if strings.HasPrefix(line, "#") {
			stripped := strings.TrimSpace(line[1:])
			buf.WriteString(stripped)
			buf.WriteByte('\n')
		} else {
			break
		}
	}
	if err := scanner.Err(); err != nil || buf.Len() == 0 {
		return ScriptFile{}, false
	}
	sf, err := parseScriptTOML(buf.String(), path)
	if err != nil {
		return ScriptFile{}, false
	}
	return sf, true
}

func parseScriptTOML(content, path string) (ScriptFile, error) {
	doc, err := toml.Parse(content)
	if err != nil {
		return ScriptFile{}, err
	}
	sf := ScriptFile{Path: path}
	if tags, ok := doc.GetStringSlice("tags"); ok {
		sf.Tags = tags
	}
	if dev, ok := doc.GetStringSlice("developer"); ok {
		sf.Developer = dev
	}
	if port, ok := doc.GetString("port"); ok {
		sf.Port = port
	}
	if sep, ok := doc.GetString("ports_separator"); ok {
		sf.PortsSeparator = sep
	}
	if cf, ok := doc.GetString("call_format"); ok {
		sf.CallFormat = cf
	}
	return sf, nil
}

// VerifyScriptPrograms checks that each script's leading program is installed in PATH.
func VerifyScriptPrograms(scripts []ScriptFile, lookPath func(string) (string, error)) error {
	for _, s := range scripts {
		cf := strings.TrimSpace(s.CallFormat)
		if cf == "" {
			continue
		}
		fields := strings.Fields(cf)
		if len(fields) == 0 {
			continue
		}
		prog := fields[0]
		if strings.Contains(prog, "=") ||
			strings.Contains(prog, "/") ||
			strings.Contains(prog, "\\") ||
			strings.Contains(prog, "$") ||
			strings.Contains(prog, "{{") {
			continue
		}
		if _, err := lookPath(prog); err != nil {
			name := s.Path
			if name == "" {
				name = "default"
			}
			return fmt.Errorf("the script %q runs %q, which is not installed or not in PATH. Install it, or skip scripts with `--scripts none` or `--no-nmap`", name, prog)
		}
	}
	return nil
}

// Render builds the final command string and argument vector for execution.
func (s Script) Render() (RenderedCommand, error) {
	if strings.TrimSpace(s.File.CallFormat) == "" {
		return RenderedCommand{}, fmt.Errorf("failed to parse execution format: empty call_format")
	}

	sep := s.File.PortsSeparator
	if sep == "" {
		sep = ","
	}

	portParts := make([]string, len(s.OpenPorts))
	for i, p := range s.OpenPorts {
		portParts[i] = strconv.Itoa(int(p))
	}
	portsStr := strings.Join(portParts, sep)
	if s.File.Port != "" {
		portsStr = s.File.Port
	}

	ipVer := "4"
	if s.IP.Is6() && !s.IP.Is4In6() {
		ipVer = "6"
	}

	tpl := s.File.CallFormat
	if strings.Contains(tpl, "{{script}}") && s.File.Path == "" {
		return RenderedCommand{}, fmt.Errorf("call_format references {{script}} but script has no file path")
	}

	replacer := strings.NewReplacer(
		"{{script}}", s.File.Path,
		"{{ip}}", s.IP.String(),
		"{{port}}", portsStr,
		"{{ipversion}}", ipVer,
	)
	renderedBase := replacer.Replace(tpl)

	display := renderedBase
	if len(s.ExtraArgs) > 0 {
		display = renderedBase + " " + strings.Join(s.ExtraArgs, " ")
	}

	if needsShell(renderedBase) {
		full := renderedBase
		if len(s.ExtraArgs) > 0 {
			quoted := make([]string, len(s.ExtraArgs))
			for i, a := range s.ExtraArgs {
				quoted[i] = shellQuote(a)
			}
			full += " " + strings.Join(quoted, " ")
		}
		return RenderedCommand{
			Display: display,
			Program: full,
			Shell:   true,
		}, nil
	}

	tokens := splitCommandTokens(renderedBase)
	if len(tokens) == 0 {
		return RenderedCommand{}, fmt.Errorf("empty command after rendering call_format")
	}
	args := append([]string(nil), tokens[1:]...)
	args = append(args, s.ExtraArgs...)

	return RenderedCommand{
		Display: display,
		Program: tokens[0],
		Args:    args,
		Shell:   false,
	}, nil
}

// Run renders and executes the script using the supplied Runner (or DefaultRunner if nil).
func (s Script) Run(ctx context.Context, runner Runner) (string, error) {
	rc, err := s.Render()
	if err != nil {
		return "", err
	}
	if runner == nil {
		runner = DefaultRunner
	}
	return runner(ctx, rc)
}

// DefaultRunner executes the rendered command directly or via the platform shell.
func DefaultRunner(ctx context.Context, rc RenderedCommand) (string, error) {
	var cmd *exec.Cmd
	if rc.Shell {
		if runtime.GOOS == "windows" {
			cmd = exec.CommandContext(ctx, "cmd.exe", "/c", rc.Program)
		} else {
			cmd = exec.CommandContext(ctx, "sh", "-c", rc.Program)
		}
	} else {
		cmd = exec.CommandContext(ctx, rc.Program, rc.Args...)
	}

	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	err := cmd.Run()
	if err != nil {
		errMsg := strings.TrimSpace(stderr.String())
		if errMsg != "" {
			return stdout.String(), fmt.Errorf("%w: %s", err, errMsg)
		}
		return stdout.String(), err
	}
	return stdout.String(), nil
}

func needsShell(s string) bool {
	if strings.ContainsAny(s, "|&;<>`$\n") {
		return true
	}
	fields := strings.Fields(s)
	if len(fields) > 0 && strings.Contains(fields[0], "=") {
		return true
	}
	return false
}

func shellQuote(s string) string {
	if s == "" {
		return `""`
	}
	if !strings.ContainsAny(s, " \t\n\"'()&|;<>") {
		return s
	}
	if runtime.GOOS == "windows" {
		return `"` + strings.ReplaceAll(s, `"`, `\"`) + `"`
	}
	return `'` + strings.ReplaceAll(s, `'`, `'\''`) + `'`
}

func splitCommandTokens(s string) []string {
	var tokens []string
	var cur strings.Builder
	var quote byte
	escaped := false

	for i := 0; i < len(s); i++ {
		c := s[i]
		if escaped {
			cur.WriteByte(c)
			escaped = false
			continue
		}
		if quote != 0 {
			if c == '\\' && quote == '"' {
				escaped = true
				continue
			}
			if c == quote {
				quote = 0
				continue
			}
			cur.WriteByte(c)
			continue
		}
		switch c {
		case '"', '\'':
			quote = c
		case ' ', '\t', '\r', '\n':
			if cur.Len() > 0 {
				tokens = append(tokens, cur.String())
				cur.Reset()
			}
		default:
			cur.WriteByte(c)
		}
	}
	if cur.Len() > 0 {
		tokens = append(tokens, cur.String())
	}
	return tokens
}
