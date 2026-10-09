//	Wormzy is a super easy. hassle free secure tool for sending and receiving files of any size!
//
// This is the main entry point for the CLI/TUI application.
// If you want to know how wormzy works in detail, please refer to the documentation.
package main

import (
	"bufio"
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"path"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"time"

	tea "github.com/charmbracelet/bubbletea"
	"github.com/charmbracelet/lipgloss"
	"github.com/mattn/go-isatty"

	"github.com/jdefrancesco/wormzy/internal/buildinfo"
	"github.com/jdefrancesco/wormzy/internal/rendezvous"
	"github.com/jdefrancesco/wormzy/internal/transport"
	"github.com/jdefrancesco/wormzy/internal/ui"
)

const (
	bannerTitleColor    = "#b7d7b1"
	bannerSubtitleColor = "#727f79"
	bannerBorderColor   = "#afcfaa"
)

// boldCodeStyle returns the style used for pairing codes in headless output.
func boldCodeStyle() lipgloss.Style {
	return lipgloss.NewStyle().Bold(true).Foreground(lipgloss.Color("#FFD75F"))
}

var (
	titleStyle = lipgloss.NewStyle().
			Bold(true).
			Foreground(lipgloss.Color(bannerTitleColor))
	subtitleStyle = lipgloss.NewStyle().
			Foreground(lipgloss.Color(bannerSubtitleColor))

	boxStyle = lipgloss.NewStyle().
			Border(lipgloss.RoundedBorder()).
			BorderForeground(lipgloss.Color(bannerBorderColor)).
			Padding(1, 3)
)

// ShowHeader renders the Wormzy CLI banner.
func ShowHeader() string {

	logo := `
██╗    ██╗ ██████╗ ██████╗ ███╗   ███╗███████╗██╗   ██╗
██║    ██║██╔═══██╗██╔══██╗████╗ ████║╚══███╔╝╚██╗ ██╔╝
██║ █╗ ██║██║   ██║██████╔╝██╔████╔██║  ███╔╝  ╚████╔╝
██║███╗██║██║   ██║██╔══██╗██║╚██╔╝██║ ███╔╝    ╚██╔╝
╚███╔███╔╝╚██████╔╝██║  ██║██║ ╚═╝ ██║███████╗   ██║
 ╚══╝╚══╝  ╚═════╝ ╚═╝  ╚═╝╚═╝     ╚═╝╚══════╝   ╚═╝
`

	title := titleStyle.Render(logo)
	subtitle := subtitleStyle.Render("secure p2p file tx/rx • noise • quic")
	ver := subtitleStyle.Render(buildinfo.Current().VersionString())
	return boxStyle.Render(title + "\n" + subtitle + "  -  " + ver)
}

type options struct {
	Mode        string
	File        string
	Code        string
	DownloadDir string
	Relay       string
	TURN        string
	RelayPin    string
	Timeout     time.Duration
	IdleTimeout time.Duration
	DevLoopback bool
	NoUPnP      bool
	ShowNetwork bool
	ShowLogs    bool
	AutoExit    bool
	LogFile     string
}

var (
	errShowHelp       = errors.New("usage shown")
	usageHeadingStyle = lipgloss.NewStyle().Bold(true).Foreground(lipgloss.Color("#FFD75F"))
	usageCommandStyle = lipgloss.NewStyle().Foreground(lipgloss.Color("#5DFF8D"))
	usageFlagStyle    = lipgloss.NewStyle().Foreground(lipgloss.Color("#FFD75F"))
	usageDescStyle    = lipgloss.NewStyle().Foreground(lipgloss.Color("#CACACA"))
)

// main parses CLI arguments and runs the requested Wormzy command.
func main() {
	if isVersionCommand(os.Args[1:]) {
		fmt.Println(buildinfo.Current().Format("wormzy"))
		return
	}
	if isCodeCommand(os.Args[1:]) {
		if err := writeGeneratedPairingCode(os.Stdout); err != nil {
			fmt.Fprintln(os.Stderr, "error:", err)
			os.Exit(1)
		}
		return
	}

	fmt.Println(ShowHeader())
	fmt.Println()

	opts, err := parseCLI(os.Args[1:])
	switch {
	case errors.Is(err, errShowHelp):
		return
	case err != nil:
		fmt.Fprintln(os.Stderr, "error:", err)
		os.Exit(1)
	}
	if err := execute(opts); err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		os.Exit(1)
	}
}

// execute validates options and runs the selected command.
func execute(opt options) error {
	if runningUnderGoTest() {
		return nil
	}

	if opt.Mode == "version" {
		fmt.Println(buildinfo.Current().Format("wormzy"))
		return nil
	}
	if opt.Mode == "code" {
		return writeGeneratedPairingCode(os.Stdout)
	}

	if opt.Mode == "info" {
		return runInfo(opt)
	}

	mode := opt.Mode
	file := opt.File
	code := opt.Code
	downloadDir := opt.DownloadDir

	if mode == "recv" {
		if code == "" {
			entered, err := promptForCode()
			if err != nil {
				return fmt.Errorf("error reading code: %w", err)
			}
			code = entered
		}
		if downloadDir == "" {
			downloadDir = "."
		}
		absDir, err := filepath.Abs(downloadDir)
		if err != nil {
			return fmt.Errorf("invalid download directory: %w", err)
		}
		if err := ensureDownloadDir(absDir); err != nil {
			return fmt.Errorf("download directory error: %w", err)
		}
		downloadDir = absDir
	} else {
		downloadDir = ""
	}

	if err := validateArgs(mode, file); err != nil {
		return err
	}

	var (
		logCloser    io.Closer
		fileReporter transport.Reporter
	)
	if opt.LogFile != "" {
		f, err := os.OpenFile(opt.LogFile, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
		if err != nil {
			return fmt.Errorf("failed to open log file: %w", err)
		}
		logCloser = f
		fileReporter = newFileReporter(f)
		fmt.Fprintf(os.Stderr, "wormzy: logging detailed output to %s\n", opt.LogFile)
		defer logCloser.Close()
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	relayAddr := resolveRelay(opt.Relay)
	cfg := transport.Config{
		Mode:             mode,
		FilePath:         file,
		Code:             code,
		RelayAddr:        relayAddr,
		TURNServers:      effectiveTURNServers(opt.TURN, relayAddr),
		RelayPin:         opt.RelayPin,
		HandshakeTimeout: opt.Timeout,
		IdleTimeout:      opt.IdleTimeout,
		Loopback:         opt.DevLoopback,
		DisableUPnP:      opt.NoUPnP || upnpDisabledByEnv(),
		DownloadDir:      downloadDir,
	}

	if !hasTTY() {
		runHeadless(ctx, cfg, fileReporter)
		return nil
	}

	session := ui.Session{
		Mode:        strings.ToUpper(mode),
		File:        displayFile(mode, file),
		Relay:       relayAddr,
		Code:        code,
		ShowNetwork: opt.ShowNetwork,
		ShowLogs:    opt.ShowLogs,
		AutoExit:    opt.AutoExit,
		DownloadDir: downloadDir,
	}
	model := ui.NewModel(session)
	prog := tea.NewProgram(model, tea.WithAltScreen())

	reporter := combineReporters(ui.NewReporter(prog), fileReporter)
	done := make(chan error, 1)

	go func() {
		result, err := transport.Run(ctx, cfg, reporter)
		done <- err
		prog.Send(ui.DoneMsg{Result: result, Err: err})
	}()

	if _, err := prog.Run(); err != nil {
		return fmt.Errorf("ui error: %w", err)
	}

	stop()

	if err := <-done; err != nil {
		return err
	}
	return nil
}

// parseCLI dispatches command-line arguments to the selected subcommand parser.
func parseCLI(args []string) (options, error) {
	if len(args) == 0 {
		printGeneralUsage()
		return options{}, errShowHelp
	}
	if isVersionCommand(args) {
		return options{Mode: "version"}, nil
	}
	switch args[0] {
	case "send":
		return parseSend(args[1:])
	case "recv":
		return parseRecv(args[1:])
	case "info":
		return parseInfo(args[1:])
	case "code":
		if len(args) != 1 {
			return options{}, errors.New("code does not accept arguments")
		}
		return options{Mode: "code"}, nil
	case "help", "-h", "--help":
		printGeneralUsage()
		return options{}, errShowHelp
	default:
		printGeneralUsage()
		return options{}, fmt.Errorf("unknown command %q", args[0])
	}
}

// isVersionCommand reports whether args request top-level version information.
func isVersionCommand(args []string) bool {
	if len(args) != 1 {
		return false
	}
	switch args[0] {
	case "version", "-version", "--version":
		return true
	default:
		return false
	}
}

// isCodeCommand reports whether args request one script-friendly pairing code.
func isCodeCommand(args []string) bool {
	return len(args) == 1 && args[0] == "code"
}

// writeGeneratedPairingCode writes one canonical cryptographically random code.
func writeGeneratedPairingCode(w io.Writer) error {
	code, err := rendezvous.GenerateCode()
	if err != nil {
		return err
	}
	_, err = fmt.Fprintln(w, code)
	return err
}

// parseSend parses options for the send command.
func parseSend(args []string) (options, error) {
	opt := options{Mode: "send"}
	fs := flag.NewFlagSet("send", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	fs.StringVar(&opt.File, "file", "", "file to send (optional if provided positionally)")
	fs.StringVar(&opt.Code, "code", "", "preselect a canonical pairing code from `wormzy code`")
	registerSharedFlags(fs, &opt)
	fs.Usage = printSendUsage

	// Allow the file argument in any position by plucking the first non-flag token
	// before parsing flags.
	var positional string
	filtered := make([]string, 0, len(args))
	for _, a := range args {
		if positional == "" && !strings.HasPrefix(a, "-") {
			positional = a
			continue
		}
		filtered = append(filtered, a)
	}

	if err := fs.Parse(filtered); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return options{}, errShowHelp
		}
		return options{}, err
	}
	rest := fs.Args()
	if opt.File == "" && positional != "" {
		opt.File = positional
	}
	if opt.File == "" && len(rest) > 0 {
		opt.File = rest[0]
		rest = rest[1:]
	}
	if len(rest) > 0 {
		printSendUsage()
		return options{}, fmt.Errorf("unexpected arguments: %s", strings.Join(rest, " "))
	}
	if opt.File == "" {
		printSendUsage()
		return options{}, fmt.Errorf("send requires a file (wormzy send <file>)")
	}
	return opt, nil
}

// parseRecv parses options for the receive command.
func parseRecv(args []string) (options, error) {
	opt := options{Mode: "recv", DownloadDir: "."}
	fs := flag.NewFlagSet("recv", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	fs.StringVar(&opt.Code, "code", "", "wormzy pairing code")
	fs.StringVar(&opt.DownloadDir, "download-dir", ".", "directory to store received files")
	registerSharedFlags(fs, &opt)
	fs.Usage = printRecvUsage
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return options{}, errShowHelp
		}
		return options{}, err
	}
	rest := fs.Args()
	if opt.Code == "" && len(rest) > 0 {
		opt.Code = rest[0]
		rest = rest[1:]
	}
	if len(rest) > 0 {
		printRecvUsage()
		return options{}, fmt.Errorf("unexpected arguments: %s", strings.Join(rest, " "))
	}
	return opt, nil
}

// parseInfo parses options for the info command.
func parseInfo(args []string) (options, error) {
	opt := options{Mode: "info"}
	fs := flag.NewFlagSet("info", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	fs.StringVar(&opt.Relay, "relay", "", "override HTTPS mailbox endpoint to check")
	fs.StringVar(&opt.TURN, "turn", "", "comma-separated authenticated TURN URLs to display")
	fs.Usage = printInfoUsage
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return options{}, errShowHelp
		}
		return options{}, err
	}
	if extra := fs.Args(); len(extra) > 0 {
		printInfoUsage()
		return options{}, fmt.Errorf("unexpected arguments: %s", strings.Join(extra, " "))
	}
	return opt, nil
}

// registerSharedFlags registers options common to send and receive commands.
func registerSharedFlags(fs *flag.FlagSet, opt *options) {
	fs.StringVar(&opt.Relay, "relay", "", "HTTPS mailbox endpoint (loopback Redis is local-development only)")
	fs.StringVar(&opt.TURN, "turn", "", "comma-separated authenticated TURN URLs (or WORMZY_TURN_URLS)")
	fs.StringVar(&opt.RelayPin, "relay-pin", "", "base64(SHA256(RawSubjectPublicKeyInfo)) HTTPS mailbox pin")
	fs.DurationVar(&opt.Timeout, "timeout", 90*time.Second, "pairing, handshake, and relay recovery setup timeout")
	fs.DurationVar(&opt.IdleTimeout, "idle-timeout", 5*time.Minute, "max idle time after pairing before aborting a stalled transfer")
	fs.BoolVar(&opt.DevLoopback, "dev-loopback", false, "use local addresses for testing")
	fs.BoolVar(&opt.NoUPnP, "no-upnp", false, "disable automatic UPnP UDP port mapping")
	fs.BoolVar(&opt.ShowNetwork, "show-network", false, "display relay/STUN diagnostics in the UI")
	fs.BoolVar(&opt.ShowLogs, "logs", false, "display detailed session logs in the UI")
	fs.BoolVar(&opt.AutoExit, "auto-exit", false, "exit automatically after a successful transfer")
	fs.StringVar(&opt.LogFile, "log-file", "", "append detailed session logs to the given file")
}

// printGeneralUsage prints the top-level command usage.
func printGeneralUsage() {
	fmt.Println(usageHeadingStyle.Render("Usage"))
	fmt.Println(usageCommandStyle.Render("  wormzy send <file> [flags]"))
	fmt.Println(usageCommandStyle.Render("  wormzy recv [code] [flags]"))
	fmt.Println(usageCommandStyle.Render("  wormzy info [flags]"))
	fmt.Println(usageCommandStyle.Render("  wormzy code"))
	fmt.Println(usageCommandStyle.Render("  wormzy version"))
	fmt.Println()
	fmt.Println(usageDescStyle.Render("Use `wormzy <command> -h` for command-specific flags."))
}

// printSendUsage prints usage for the send command.
func printSendUsage() {
	fmt.Println(usageHeadingStyle.Render("wormzy send"))
	fmt.Println(usageDescStyle.Render("Send a file to your peer. Provide the file as a positional argument or with --file."))
	fmt.Println()
	fmt.Println(usageHeadingStyle.Render("Flags"))
	fmt.Println(formatFlagLine("--file", "file to send (optional if provided positionally)"))
	fmt.Println(formatFlagLine("--code", "preselect a canonical code generated by `wormzy code`"))
	printSharedFlags()
}

// printRecvUsage prints usage for the receive command.
func printRecvUsage() {
	fmt.Println(usageHeadingStyle.Render("wormzy recv"))
	fmt.Println(usageDescStyle.Render("Receive a file from your peer. Leave the code blank to be prompted interactively."))
	fmt.Println()
	fmt.Println(usageHeadingStyle.Render("Flags"))
	fmt.Println(formatFlagLine("--code", "pairing code provided by the sender"))
	fmt.Println(formatFlagLine("--download-dir", "directory to store received files (default .)"))
	printSharedFlags()
}

// printSharedFlags prints options common to send and receive commands.
func printSharedFlags() {
	fmt.Println(formatFlagLine("--relay", "HTTPS mailbox endpoint (loopback Redis is local-development only)"))
	fmt.Println(formatFlagLine("--turn", "comma-separated authenticated TURN URLs (or env WORMZY_TURN_URLS)"))
	fmt.Println(formatFlagLine("--relay-pin", "base64(SHA256(RawSubjectPublicKeyInfo)) HTTPS mailbox pin"))
	fmt.Println(formatFlagLine("--timeout", "pairing, handshake, and relay recovery setup timeout (default 1m30s)"))
	fmt.Println(formatFlagLine("--idle-timeout", "max idle time after pairing before aborting (default 5m0s)"))
	fmt.Println(formatFlagLine("--dev-loopback", "keep traffic on localhost for demos"))
	fmt.Println(formatFlagLine("--no-upnp", "disable automatic UPnP UDP port mapping"))
	fmt.Println(formatFlagLine("--show-network", "display relay/STUN diagnostics in the UI"))
	fmt.Println(formatFlagLine("--logs", "display detailed session logs in the UI"))
	fmt.Println(formatFlagLine("--auto-exit", "return to the shell after a successful transfer"))
	fmt.Println(formatFlagLine("--log-file", "append detailed session logs to the given file"))
}

// printInfoUsage prints usage for the info command.
func printInfoUsage() {
	fmt.Println(usageHeadingStyle.Render("wormzy info"))
	fmt.Println(usageDescStyle.Render("Check which mailbox/rendezvous endpoint will be used and whether it is reachable."))
	fmt.Println()
	fmt.Println(usageHeadingStyle.Render("Flags"))
	fmt.Println(formatFlagLine("--relay", "override HTTPS mailbox endpoint to probe"))
	fmt.Println(formatFlagLine("--turn", "comma-separated authenticated TURN URLs (or env WORMZY_TURN_URLS)"))
}

// formatFlagLine formats a name and description for CLI output.
func formatFlagLine(name, desc string) string {
	return fmt.Sprintf("  %s %s", usageFlagStyle.Render(name), usageDescStyle.Render(desc))
}

// runInfo reports the configured relay and TURN endpoints and probes relay reachability.
func runInfo(opt options) error {
	relay := resolveRelay(opt.Relay)
	turns := effectiveTURNServers(opt.TURN, relay)
	fmt.Println(usageHeadingStyle.Render("Mailbox probe"))
	env := os.Getenv("WORMZY_RELAY_URL")
	if env == "" {
		env = "(not set)"
	} else {
		env = formatMailboxEndpointSummary(env)
	}
	turnEnv := formatTURNServerSummary(resolveTURNServers(""))
	fmt.Println(formatFlagLine("Resolved mailbox", formatMailboxEndpointSummary(relay)))
	fmt.Println(formatFlagLine("WORMZY_RELAY_URL", env))
	fmt.Println(formatFlagLine("TURN servers", formatTURNServerSummary(turns)))
	fmt.Println(formatFlagLine("WORMZY_TURN_URLS", turnEnv))
	if err := probeRelay(relay); err != nil {
		fmt.Println(formatFlagLine("Status", fmt.Sprintf("unreachable (%v)", err)))
		return err
	}
	fmt.Println(formatFlagLine("Status", "reachable"))
	return nil
}

// formatMailboxEndpointSummary removes URL credentials and query values from diagnostic output.
func formatMailboxEndpointSummary(raw string) string {
	raw = strings.TrimSpace(raw)
	if !strings.Contains(raw, "://") {
		if strings.ContainsAny(raw, "@?#") {
			return "(invalid endpoint redacted)"
		}
		return raw
	}
	parsed, err := url.Parse(raw)
	if err != nil || parsed == nil || parsed.Opaque != "" || (parsed.Scheme != "unix" && parsed.Host == "") {
		return "(invalid endpoint redacted)"
	}
	parsed.User = nil
	parsed.RawQuery = ""
	parsed.ForceQuery = false
	parsed.Fragment = ""
	return parsed.String()
}

// probeRelay checks whether a relay endpoint accepts connections.
func probeRelay(relay string) error {
	if err := transport.ValidateMailboxEndpoint(relay); err != nil {
		return err
	}
	if strings.HasPrefix(relay, "http://") || strings.HasPrefix(relay, "https://") {
		return probeHTTPRelay(relay)
	}
	target, err := relayDialTarget(relay)
	if err != nil {
		return err
	}
	network := "tcp"
	if strings.HasPrefix(relay, "unix://") {
		network = "unix"
	}
	conn, err := net.DialTimeout(network, target, 3*time.Second)
	if err != nil {
		return err
	}
	_ = conn.Close()
	return nil
}

// probeHTTPRelay checks an HTTP relay's health endpoint.
func probeHTTPRelay(relay string) error {
	u, err := url.Parse(relay)
	if err != nil {
		return err
	}
	u.Path = path.Join(u.Path, "/healthz")
	client := http.Client{
		Timeout: 3 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	resp, err := client.Get(u.String())
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode < http.StatusOK || resp.StatusCode >= http.StatusMultipleChoices {
		return fmt.Errorf("healthz returned %s", resp.Status)
	}
	return nil
}

// relayDialTarget converts a relay endpoint into a TCP dial address.
func relayDialTarget(relay string) (string, error) {
	if strings.Contains(relay, "://") {
		u, err := url.Parse(relay)
		if err != nil {
			return "", err
		}
		if u.Scheme == "unix" {
			if u.Path == "" {
				return "", errors.New("unix relay socket path is empty")
			}
			return u.Path, nil
		}
		host := u.Hostname()
		if host == "" {
			return "", errors.New("relay host is empty")
		}
		port := u.Port()
		if port == "" {
			switch u.Scheme {
			case "https", "wss":
				port = "443"
			case "redis", "rediss":
				port = "6379"
			default:
				port = "80"
			}
		}
		return net.JoinHostPort(host, port), nil
	}
	return relay, nil
}

// validateArgs checks required arguments for the chosen mode.
func validateArgs(mode, file string) error {
	if mode != "send" && mode != "recv" {
		if mode == "" {
			return fmt.Errorf("missing command; run `wormzy send <file>` or `wormzy recv`")
		}
		return fmt.Errorf("unknown mode %q; use send or recv", mode)
	}
	if mode == "send" && file == "" {
		return fmt.Errorf("send requires a file (wormzy send <file>)")
	}
	if mode == "send" {
		info, err := os.Stat(file)
		if err != nil {
			return fmt.Errorf("cannot access %q: %w", file, err)
		}
		if info.IsDir() {
			return fmt.Errorf("cannot send directory %q; archive or compress it first, then send the resulting file", file)
		}
		if !info.Mode().IsRegular() {
			return fmt.Errorf("cannot send %q because it is not a regular file", file)
		}
	}
	return nil
}

// displayFile returns a UI-friendly label for the file being transferred.
func displayFile(mode, file string) string {
	if mode != "send" || file == "" {
		return "waiting for manifest"
	}
	return filepath.Base(file)
}

// runningUnderGoTest reports whether we're running under `go test`.
func runningUnderGoTest() bool {
	return flag.Lookup("test.v") != nil
}

// hasTTY reports whether stdin/stdout are interactive terminals.
func hasTTY() bool {
	return isatty.IsTerminal(os.Stdout.Fd()) && isatty.IsTerminal(os.Stdin.Fd())
}

// runHeadless runs the transport with console output when no TTY is available.
func runHeadless(ctx context.Context, cfg transport.Config, extra transport.Reporter) {
	fmt.Println("wormzy: TTY not detected, running headless")
	consoleReporter := newHeadlessReporter(os.Stdout)
	reporter := combineReporters(consoleReporter, extra)
	result, err := transport.Run(ctx, cfg, reporter)
	if err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		os.Exit(1)
	}
	if result != nil {
		if result.Code != "" {
			consoleReporter.PrintPairingCode(result.Code)
		}
		if result.FilePath != "" {
			fmt.Printf("File: %s\n", result.FilePath)
		}
		if result.FileSize > 0 {
			fmt.Printf("Size: %d bytes\n", result.FileSize)
		}
		if result.FileHash != "" {
			fmt.Printf("BLAKE3-256: %s\n", result.FileHash)
		}
		if result.Transport != "" {
			fmt.Printf("Path: %s (%s)\n", strings.ToUpper(result.Transport), result.Candidate)
		}
	}
}

type headlessReporter struct {
	out      io.Writer
	codeOnce sync.Once
}

// newHeadlessReporter returns a console reporter that publishes the pairing code immediately.
func newHeadlessReporter(out io.Writer) *headlessReporter {
	if out == nil {
		out = io.Discard
	}
	return &headlessReporter{out: out}
}

// Logf writes a detailed headless transport message.
func (r *headlessReporter) Logf(format string, args ...interface{}) {
	fmt.Fprintf(r.out, "[wormzy] "+format+"\n", args...)
}

// Stage prints the pairing code as soon as rendezvous assigns it.
func (r *headlessReporter) Stage(stage transport.Stage, _ transport.StageState, detail string) {
	if stage != transport.StageRendezvous || !strings.HasPrefix(detail, "code ") {
		return
	}
	r.PrintPairingCode(strings.TrimSpace(strings.TrimPrefix(detail, "code ")))
}

// PrintPairingCode writes a non-empty pairing code at most once.
func (r *headlessReporter) PrintPairingCode(code string) {
	code = strings.TrimSpace(code)
	if code == "" {
		return
	}
	r.codeOnce.Do(func() {
		fmt.Fprintf(r.out, "Pairing code: %s\n", boldCodeStyle().Render(code))
	})
}

// promptForCode reads a pairing code from stdin.
func promptForCode() (string, error) {
	reader := bufio.NewReader(os.Stdin)
	prompt := lipgloss.NewStyle().Foreground(lipgloss.Color("#777777")).Render("Pairing code → ")
	fmt.Print(prompt)
	code, err := reader.ReadString('\n')
	if err != nil && err != io.EOF {
		return "", err
	}
	return strings.TrimSpace(code), nil
}

// resolveRelay determines the mailbox/rendezvous endpoint.
func resolveRelay(flagValue string) string {
	if flagValue != "" {
		return flagValue
	}
	if env := os.Getenv("WORMZY_RELAY_URL"); env != "" {
		return env
	}
	if env := os.Getenv("WORMZY_RELAY"); env != "" {
		return env
	}
	if cfg, ok := relayFromConfig(); ok {
		return cfg
	}
	return transport.DefaultRelay()
}

// effectiveTURNServers returns configured TURN servers or relay-derived defaults.
func effectiveTURNServers(flagValue, relayAddr string) []string {
	if turns := resolveTURNServers(flagValue); len(turns) > 0 {
		return turns
	}
	return transport.DefaultTURNServers(relayAddr)
}

// resolveTURNServers parses and deduplicates TURN servers from flags or the environment.
func resolveTURNServers(flagValue string) []string {
	raw := strings.TrimSpace(flagValue)
	if raw == "" {
		raw = strings.TrimSpace(os.Getenv("WORMZY_TURN_URLS"))
	}
	if raw == "" {
		return nil
	}
	// Allow operators to pass either comma/semicolon lists or whitespace-separated values.
	parts := strings.FieldsFunc(raw, func(r rune) bool {
		switch r {
		case ',', ';', ' ', '\n', '\t':
			return true
		default:
			return false
		}
	})
	if len(parts) == 0 {
		return nil
	}
	out := make([]string, 0, len(parts))
	seen := make(map[string]struct{}, len(parts))
	for _, part := range parts {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		if _, ok := seen[part]; ok {
			continue
		}
		// Deduplicate exact entries to avoid duplicate candidate gathering work.
		seen[part] = struct{}{}
		out = append(out, part)
	}
	return out
}

// upnpDisabledByEnv reports whether WORMZY_UPNP explicitly disables UPnP.
func upnpDisabledByEnv() bool {
	switch strings.ToLower(strings.TrimSpace(os.Getenv("WORMZY_UPNP"))) {
	case "0", "false", "no", "off", "disabled":
		return true
	default:
		return false
	}
}

// formatTURNServerSummary formats TURN endpoints without exposing credentials.
func formatTURNServerSummary(servers []string) string {
	if len(servers) == 0 {
		return "(none)"
	}
	redacted := make([]string, 0, len(servers))
	for _, server := range servers {
		redacted = append(redacted, transport.RedactICEServerEndpoint(server))
	}
	return strings.Join(redacted, ", ")
}

// relayFromConfig reads an optional relay override from config files.
func relayFromConfig() (string, bool) {
	paths := []string{
		filepath.Join(os.Getenv("XDG_CONFIG_HOME"), "wormzy", "relay"),
		filepath.Join(os.Getenv("HOME"), ".config", "wormzy", "relay"),
		"/etc/wormzy/relay",
	}
	for _, p := range paths {
		if p == "" {
			continue
		}
		data, err := os.ReadFile(p) // #nosec G304,G703 -- these are the invoking user's explicit config search paths.
		if err != nil {
			continue
		}
		if v := strings.TrimSpace(string(data)); v != "" {
			return v, true
		}
	}
	return "", false
}

// ensureDownloadDir validates or creates a download directory.
func ensureDownloadDir(path string) error {
	info, err := os.Stat(path)
	switch {
	case err == nil:
		if !info.IsDir() {
			return fmt.Errorf("%s is not a directory", path)
		}
		return nil
	case os.IsNotExist(err):
		return os.MkdirAll(path, 0o750)
	default:
		return err
	}
}

// combineReporters fans out reporting to all non-nil reporters.
func combineReporters(reporters ...transport.Reporter) transport.Reporter {
	var active []transport.Reporter
	for _, r := range reporters {
		if r != nil {
			active = append(active, r)
		}
	}
	if len(active) == 0 {
		return nil
	}
	return reporterMux{reporters: active}
}

type reporterMux struct {
	reporters []transport.Reporter
}

// Logf forwards a formatted log message to each reporter.
func (m reporterMux) Logf(format string, args ...any) {
	for _, r := range m.reporters {
		if r != nil {
			r.Logf(format, args...)
		}
	}
}

// Stage forwards a stage update to each reporter.
func (m reporterMux) Stage(stage transport.Stage, state transport.StageState, detail string) {
	for _, r := range m.reporters {
		if r != nil {
			r.Stage(stage, state, detail)
		}
	}
}

// newFileReporter creates a reporter that appends detailed logs to w.
func newFileReporter(w io.Writer) transport.Reporter {
	if w == nil {
		return nil
	}
	return &fileReporter{out: w}
}

type fileReporter struct {
	mu  sync.Mutex
	out io.Writer
}

// Logf appends a timestamped log message to the output.
func (f *fileReporter) Logf(format string, args ...any) {
	if f == nil || f.out == nil {
		return
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	fmt.Fprintf(f.out, "[%s] LOG %s\n", time.Now().Format(time.RFC3339Nano), fmt.Sprintf(format, args...))
}

// Stage appends a timestamped stage update to the output.
func (f *fileReporter) Stage(stage transport.Stage, state transport.StageState, detail string) {
	if f == nil || f.out == nil {
		return
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if stage == transport.StageRendezvous && strings.HasPrefix(detail, "code ") {
		detail = "code [redacted]"
	}
	fmt.Fprintf(
		f.out,
		"[%s] STAGE %s %s %s\n",
		time.Now().Format(time.RFC3339Nano),
		stage,
		stageStateString(state),
		detail,
	)
}

// stageStateString provides stable strings for stage state logs.
func stageStateString(state transport.StageState) string {
	switch state {
	case transport.StageStatePending:
		return "pending"
	case transport.StageStateRunning:
		return "running"
	case transport.StageStateDone:
		return "done"
	case transport.StageStateError:
		return "error"
	default:
		return fmt.Sprintf("state(%d)", state)
	}
}
