// Command dashboard is the operator console for a Wormzy deployment. It reads
// session, service-heartbeat, and control state from the mailbox's Redis and
// lets an operator drain new sessions or remove a stuck one. Redis access is
// the authorization boundary: anyone who can run this against the instance
// can take those actions.
package main

import (
	"context"
	"flag"
	"fmt"
	"os"
	"sort"
	"strings"
	"time"
	"unicode"

	tea "github.com/charmbracelet/bubbletea"
	"github.com/charmbracelet/lipgloss"
	"github.com/charmbracelet/x/ansi"

	"github.com/jdefrancesco/wormzy/internal/buildinfo"
	"github.com/jdefrancesco/wormzy/internal/transport"
)

// main parses flags, connects the metrics collector, and runs the console.
func main() {
	var (
		redisURL = flag.String("redis", defaultRedisURL(), "redis URL (rediss://user:pass@host:port)")
		prefix   = flag.String("prefix", "wormzy", "redis key prefix")
		refresh  = flag.Duration("refresh", 5*time.Second, "refresh interval")
		version  = flag.Bool("version", false, "print version and exit")
	)
	flag.Parse()
	if *version {
		fmt.Println(buildinfo.Current().Format("dashboard"))
		return
	}

	if *redisURL == "" {
		fmt.Fprintln(os.Stderr, "error: redis URL required; pass -redis or set WORMZY_METRICS_REDIS")
		os.Exit(1)
	}

	collector, err := transport.NewMetricsCollector(*redisURL, *prefix)
	if err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		os.Exit(1)
	}
	defer collector.Close()

	model := newDashboardModel(collector, *refresh)
	if _, err := tea.NewProgram(model, tea.WithAltScreen()).Run(); err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		os.Exit(1)
	}
}

// defaultRedisURL picks the Redis URL from the environment, in order:
// WORMZY_METRICS_REDIS, WORMZY_REDIS_URL, then WORMZY_RELAY_URL if it is a
// redis URL. Empty means the operator must pass -redis.
func defaultRedisURL() string {
	if v := os.Getenv("WORMZY_METRICS_REDIS"); v != "" {
		return v
	}
	if v := os.Getenv("WORMZY_REDIS_URL"); v != "" {
		return v
	}
	if v := os.Getenv("WORMZY_RELAY_URL"); strings.HasPrefix(strings.ToLower(v), "redis") {
		return v
	}
	return ""
}

// dashboardModel is the console state. pending holds an operator action
// awaiting y/n confirmation, and controlBusy blocks further input while one
// is being applied.
type dashboardModel struct {
	collector *transport.MetricsCollector
	refresh   time.Duration

	metrics *transport.RelayMetrics
	err     error
	loading bool

	width    int
	height   int
	verbose  bool
	showHelp bool

	selectedSession int
	pending         *controlAction
	controlBusy     bool
	notice          string
}

// controlKind names an operator action.
type controlKind string

const (
	controlDrain     controlKind = "drain"
	controlTerminate controlKind = "terminate"
)

// controlAction is an operator action awaiting confirmation. code is the
// opaque session ID to act on; label is the display alias shown to the
// operator.
type controlAction struct {
	kind     controlKind
	code     string
	label    string
	draining bool
}

// newDashboardModel returns a model that starts loading in verbose mode.
func newDashboardModel(collector *transport.MetricsCollector, refresh time.Duration) dashboardModel {
	if refresh <= 0 {
		refresh = 5 * time.Second
	}
	return dashboardModel{
		collector: collector,
		refresh:   refresh,
		loading:   true,
		verbose:   true, // Start in verbose mode
	}
}

// Init starts the first fetch and the refresh ticker.
func (m dashboardModel) Init() tea.Cmd {
	return tea.Batch(fetchMetricsCmd(m.collector), tickCmd(m.refresh))
}

// Update handles keys, fetch results, and ticks. Destructive keys (x, d)
// only stage an action; it runs after the operator confirms with y. Ticks
// skip a fetch while one is in flight so slow Redis never queues requests.
func (m dashboardModel) Update(msg tea.Msg) (tea.Model, tea.Cmd) {
	switch msg := msg.(type) {
	case tea.WindowSizeMsg:
		m.width = msg.Width
		m.height = msg.Height
	case tea.KeyMsg:
		key := msg.String()
		if key == "ctrl+c" || key == "q" {
			return m, tea.Quit
		}
		if m.pending != nil {
			switch key {
			case "y":
				action := *m.pending
				m.pending = nil
				m.controlBusy = true
				m.notice = "Applying operator action…"
				return m, executeControlCmd(m.collector, action)
			case "n", "esc":
				m.pending = nil
				m.notice = "Operator action canceled"
			}
			return m, nil
		}
		if m.controlBusy {
			return m, nil
		}
		switch key {
		case "r":
			if m.loading {
				return m, nil
			}
			m.loading = true
			return m, fetchMetricsCmd(m.collector)
		case "v":
			m.verbose = !m.verbose
		case "h", "?":
			m.showHelp = !m.showHelp
		case "j", "down":
			if m.metrics != nil && m.selectedSession+1 < len(m.metrics.Active) {
				m.selectedSession++
			}
		case "k", "up":
			if m.selectedSession > 0 {
				m.selectedSession--
			}
		case "x":
			if m.metrics == nil || len(m.metrics.Active) == 0 {
				m.notice = "No unresolved session selected"
				break
			}
			m.pending = &controlAction{
				kind:  controlTerminate,
				code:  m.metrics.Active[m.selectedSession].ID,
				label: m.metrics.Active[m.selectedSession].Code,
			}
		case "d":
			if m.metrics == nil {
				m.notice = "Control state is not loaded"
				break
			}
			m.pending = &controlAction{
				kind:     controlDrain,
				draining: !m.metrics.Control.Draining,
			}
		}
	case metricsMsg:
		m.metrics = msg.metrics
		m.err = nil
		m.loading = false
		if len(m.metrics.Active) == 0 {
			m.selectedSession = 0
		} else if m.selectedSession >= len(m.metrics.Active) {
			m.selectedSession = len(m.metrics.Active) - 1
		}
	case errMsg:
		m.err = msg.err
		m.loading = false
	case controlMsg:
		m.controlBusy = false
		if msg.err != nil {
			m.err = msg.err
			m.notice = "Operator action failed"
			return m, nil
		}
		m.notice = msg.message
		m.loading = true
		return m, fetchMetricsCmd(m.collector)
	case tickMsg:
		cmds := []tea.Cmd{tickCmd(m.refresh)}
		if !m.loading {
			m.loading = true
			cmds = append(cmds, fetchMetricsCmd(m.collector))
		}
		return m, tea.Batch(cmds...)
	}
	return m, nil
}

// View renders the console with a shared panel width for the current terminal.
func (m dashboardModel) View() string {
	// Leave room for a wide glyph as well as padding and borders.
	if m.width > 0 && m.width < bubbleBoxStyle.GetHorizontalFrameSize()+2 {
		return ansi.Hardwrap("Widen the terminal to view the dashboard.", m.width, true)
	}
	panelWidth := dashboardPanelWidth(m.width)
	var b strings.Builder
	b.WriteString(headerStyle.Render("wormzy operator console"))
	b.WriteString("\n")

	switch {
	case m.metrics == nil && m.err != nil:
		b.WriteString(renderErrorPanel(m.err, panelWidth))
	case m.metrics == nil && m.loading:
		b.WriteString(subtleStyle.Render("Collecting metrics from Redis…"))
	case m.metrics == nil:
		b.WriteString(subtleStyle.Render("No data yet. Press r to retry."))
	default:
		if m.showHelp {
			b.WriteString(renderHelp(panelWidth))
		} else {
			b.WriteString(renderServicePanel(m.metrics, panelWidth))
			b.WriteString("\n\n")
			b.WriteString(renderSummary(m.metrics, m.loading, m.verbose, panelWidth))
			b.WriteString("\n\n")
			b.WriteString(renderSessionPanels(m.metrics, m.verbose, m.selectedSession, panelWidth))
			b.WriteString("\n\n")
			b.WriteString(renderControlPanel(m.metrics, m.pending, m.controlBusy, m.notice, m.selectedSession, panelWidth))
			if m.err != nil {
				b.WriteString("\n\n")
				b.WriteString(renderErrorPanel(m.err, panelWidth))
			}
			b.WriteString("\n\n")
			b.WriteString(renderFooter(m.metrics.Generated, m.loading, m.verbose))
		}
	}
	return b.String()
}

// dashboardPanelWidth caps the outer panel width while fitting smaller terminals.
func dashboardPanelWidth(terminalWidth int) int {
	const defaultWidth = 100
	if terminalWidth <= 0 || terminalWidth > defaultWidth {
		return defaultWidth
	}
	return terminalWidth
}

// renderDashboardPanel wraps and pads content inside a panel of the given outer width.
func renderDashboardPanel(style lipgloss.Style, body string, width int) string {
	contentWidth := width - style.GetHorizontalFrameSize()
	// Keep wide glyphs and long tokens within the content area before adding borders.
	body = ansi.Hardwrap(ansi.Wrap(body, contentWidth, ""), contentWidth, true)
	// Lip Gloss includes padding in Width, but adds the border outside it.
	return style.Width(width - style.GetHorizontalBorderSize()).Render(body)
}

// metricsMsg delivers a successful metrics snapshot.
type metricsMsg struct {
	metrics *transport.RelayMetrics
}

// errMsg delivers a failed metrics fetch.
type errMsg struct {
	err error
}

// tickMsg fires on each refresh interval.
type tickMsg struct{}

// controlMsg reports the result of an operator action.
type controlMsg struct {
	message string
	err     error
}

// fetchMetricsCmd collects one snapshot with a 5s timeout.
func fetchMetricsCmd(mc *transport.MetricsCollector) tea.Cmd {
	return func() tea.Msg {
		if mc == nil {
			return errMsg{err: fmt.Errorf("metrics collector not configured")}
		}
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		metrics, err := mc.Collect(ctx)
		if err != nil {
			return errMsg{err: err}
		}
		return metricsMsg{metrics: metrics}
	}
}

// tickCmd schedules the next refresh tick.
func tickCmd(interval time.Duration) tea.Cmd {
	return tea.Tick(interval, func(time.Time) tea.Msg {
		return tickMsg{}
	})
}

// executeControlCmd applies a confirmed operator action with a 5s timeout.
func executeControlCmd(mc *transport.MetricsCollector, action controlAction) tea.Cmd {
	return func() tea.Msg {
		if mc == nil {
			return controlMsg{err: fmt.Errorf("operator controls are not configured")}
		}
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		switch action.kind {
		case controlDrain:
			if err := mc.SetDraining(ctx, action.draining); err != nil {
				return controlMsg{err: err}
			}
			if action.draining {
				return controlMsg{message: "New sessions are now draining"}
			}
			return controlMsg{message: "New sessions are now accepted"}
		case controlTerminate:
			if err := mc.TerminateSession(ctx, action.code); err != nil {
				return controlMsg{err: err}
			}
			return controlMsg{message: fmt.Sprintf("Session %s removed", action.label)}
		default:
			return controlMsg{err: fmt.Errorf("unknown operator action %q", action.kind)}
		}
	}
}

// renderServicePanel displays mailbox and relay process telemetry.
func renderServicePanel(metrics *transport.RelayMetrics, width int) string {
	intake := successStyle.Render("ACCEPTING")
	if metrics.Control.Draining {
		intake = warningStyle.Render("DRAINING")
	}
	lines := []string{
		titleStyle.Render("Server status"),
		fmt.Sprintf("Intake  %s    Redis  %s", intake, subtleStyle.Render(metrics.RedisLatency.Round(time.Microsecond).String())),
		"",
	}
	for _, service := range metrics.Services {
		serviceName := safeTerminalText(service.Name)
		status := errorStyle.Render("no heartbeat")
		if service.Online {
			status = successStyle.Render("online")
		}
		switch serviceName {
		case "mailbox":
			lines = append(lines, fmt.Sprintf(
				"%-8s %-14s uptime %s",
				serviceName,
				status,
				humanDuration(service.Uptime),
			))
			lines = append(lines, fmt.Sprintf(
				"  %d requests • %d active • %d errors",
				service.Requests,
				service.ActiveRequests,
				service.RequestErrors,
			))
		case "relay":
			lines = append(lines, fmt.Sprintf(
				"%-8s %-14s uptime %s",
				serviceName,
				status,
				humanDuration(service.Uptime),
			))
			lines = append(lines, fmt.Sprintf(
				"  %d connections active (%d total) • %d waiting • %d pairs active (%d done)",
				service.ActiveConnections,
				service.Connections,
				service.WaitingPeers,
				service.ActivePairs,
				service.CompletedPairs,
			))
			lines = append(lines, fmt.Sprintf(
				"  %s relayed • %d errors",
				formatBytes(service.BytesRelayed),
				service.Errors,
			))
		default:
			lines = append(lines, fmt.Sprintf("%-8s %-14s uptime %s", serviceName, status, humanDuration(service.Uptime)))
		}
		if service.LastError != "" {
			lines = append(lines, "         last error: "+errorStyle.Render(truncateMiddle(safeTerminalText(service.LastError), 96)))
		}
	}
	return renderDashboardPanel(bubbleBoxStyle, strings.Join(lines, "\n"), width)
}

// renderSummary displays transfer totals and the current P2P success rate.
func renderSummary(metrics *transport.RelayMetrics, loading bool, verbose bool, width int) string {
	var lines []string

	// Calculate P2P success rate
	totalCompleted := metrics.P2PTransfers + metrics.RelayTransfers
	var p2pRate float64
	if totalCompleted > 0 {
		p2pRate = float64(metrics.P2PTransfers) / float64(totalCompleted) * 100
	}

	// Header with P2P rate indicator
	p2pIndicator := renderP2PIndicator(p2pRate, totalCompleted)
	lines = append(lines, titleStyle.Render("Transfer telemetry (current TTL window)"))
	lines = append(lines, "")
	lines = append(lines, p2pIndicator)
	lines = append(lines, "")

	// Core metrics
	lines = append(lines, fmt.Sprintf("Total sessions    %s", summaryValue(metrics.TotalSessions)))
	lines = append(lines, fmt.Sprintf("Active sessions   %s", summaryValue(metrics.ActiveSessions)))

	if verbose {
		lines = append(lines, fmt.Sprintf(" • waiting recv   %s", summaryValue(metrics.WaitingForReceiver)))
		lines = append(lines, fmt.Sprintf(" • waiting send   %s", summaryValue(metrics.WaitingForSender)))
	}

	lines = append(lines, fmt.Sprintf("Completed         %s", summaryValue(metrics.CompletedSessions)))
	lines = append(lines, fmt.Sprintf("Failed            %s", summaryValue(metrics.FailedSessions)))

	// P2P vs Relay with percentage
	if totalCompleted > 0 {
		lines = append(lines, fmt.Sprintf("P2P transfers     %s (%.1f%%)",
			summaryValue(metrics.P2PTransfers), p2pRate))
		lines = append(lines, fmt.Sprintf("Relay transfers   %s (%.1f%%)",
			summaryValue(metrics.RelayTransfers), 100-p2pRate))
	} else {
		lines = append(lines, fmt.Sprintf("P2P vs Relay      %s / %s",
			summaryValue(metrics.P2PTransfers), summaryValue(metrics.RelayTransfers)))
	}

	if metrics.TotalBytes > 0 {
		lines = append(lines, fmt.Sprintf("Data transferred  %s", summaryBytes(metrics.TotalBytes)))
	}

	if verbose {
		if metrics.AvgDuration > 0 {
			lines = append(lines, fmt.Sprintf("Avg duration      %s", subtleStyle.Render(humanDuration(metrics.AvgDuration))))
		}
		if metrics.AvgThroughputMBps > 0 {
			lines = append(lines, fmt.Sprintf("Avg throughput    %s", subtleStyle.Render(fmt.Sprintf("%.1f MB/s", metrics.AvgThroughputMBps))))
		}
	}

	if loading {
		lines = append(lines, "")
		lines = append(lines, warningStyle.Render("Refreshing…"))
	}

	return renderDashboardPanel(bubbleBoxStyle, strings.Join(lines, "\n"), width)
}

// renderP2PIndicator grades the direct-connection success rate (percent)
// so operators can spot NAT traversal regressions at a glance.
func renderP2PIndicator(rate float64, total int) string {
	if total == 0 {
		return subtleStyle.Render("No completed transfers yet")
	}

	var indicator, label, color string
	switch {
	case rate >= 80:
		indicator = "🟢 EXCELLENT"
		label = "P2P working great!"
		color = "#5DFF8D"
	case rate >= 70:
		indicator = "🟢 GOOD"
		label = "P2P success rate healthy"
		color = "#5DFF8D"
	case rate >= 50:
		indicator = "🟡 FAIR"
		label = "Room for P2P improvement"
		color = "#FF8FA3"
	case rate >= 30:
		indicator = "🟠 POOR"
		label = "P2P struggling - check logs"
		color = "#FF8FA3"
	default:
		indicator = "🔴 CRITICAL"
		label = "P2P mostly failing - investigate"
		color = "#FF4D6D"
	}

	styleColor := lipgloss.NewStyle().Foreground(lipgloss.Color(color)).Bold(true)
	return fmt.Sprintf("%s  %.1f%% P2P  %s",
		styleColor.Render(indicator),
		rate,
		subtleStyle.Render(fmt.Sprintf("(%s)", label)))
}

// renderSessionPanels stacks session lists and diagnostic counters at the same width.
func renderSessionPanels(metrics *transport.RelayMetrics, verbose bool, selected int, width int) string {
	active := renderSessionList("Live / unresolved sessions", metrics.Active, metrics.Generated, true, verbose, selected, width)
	recent := renderSessionList("Recent activity", metrics.Recent, metrics.Generated, false, verbose, -1, width)
	debug := renderDebugPanel(metrics, verbose, width)
	return lipgloss.JoinVertical(lipgloss.Left, active, recent, debug)
}

// renderSessionList displays session rows and marks the selected operator target.
func renderSessionList(title string, sessions []transport.SessionSnapshot, ref time.Time, showTTL bool, verbose bool, selected int, width int) string {
	var rows []string
	if verbose {
		rows = []string{
			"  " + fmt.Sprintf("%-12s %-12s %-10s %-10s %-12s %s",
				"Code", "State", "Size", "Duration", "Candidate", columnLabel(showTTL)),
		}
	} else {
		rows = []string{
			"  " + fmt.Sprintf("%-12s %-10s %-10s %-10s %s",
				"Code", "State", "Size", "Duration", columnLabel(showTTL)),
		}
	}

	if len(sessions) == 0 {
		rows = append(rows, subtleStyle.Render("no sessions to display"))
	} else {
		for i, sess := range sessions {
			marker := "  "
			if i == selected {
				marker = successStyle.Render("› ")
			}
			rows = append(rows, marker+renderSessionRow(sess, ref, showTTL, verbose))
		}
	}
	body := titleStyle.Render(title) + "\n" + strings.Join(rows, "\n")
	return renderDashboardPanel(bubbleBoxStyle, body, width)
}

// renderControlPanel displays intake state, controls, and action confirmations.
func renderControlPanel(metrics *transport.RelayMetrics, pending *controlAction, busy bool, notice string, selected int, width int) string {
	intake := successStyle.Render("accepting new sessions")
	if metrics.Control.Draining {
		intake = warningStyle.Render("draining new sessions")
	}
	selectedCode := "none"
	if len(metrics.Active) > 0 && selected >= 0 && selected < len(metrics.Active) {
		selectedCode = truncateMiddle(safeTerminalText(metrics.Active[selected].Code), 32)
	}
	lines := []string{
		titleStyle.Render("Operator controls"),
		fmt.Sprintf("Intake: %s    Selected: %s", intake, selectedCode),
		"j/k select • x terminate selected session • d toggle drain mode",
	}
	if busy {
		lines = append(lines, warningStyle.Render("Applying operator action…"))
	} else if pending != nil {
		var prompt string
		switch pending.kind {
		case controlTerminate:
			prompt = fmt.Sprintf("Remove session %s? This cannot stop an established P2P connection.", truncateMiddle(safeTerminalText(pending.label), 32))
		case controlDrain:
			if pending.draining {
				prompt = "Stop accepting new sessions? Existing transfers are left alone."
			} else {
				prompt = "Resume accepting new sessions?"
			}
		}
		lines = append(lines, warningStyle.Render(prompt+"  y confirm • n cancel"))
	} else if notice != "" {
		lines = append(lines, subtleStyle.Render(safeTerminalText(notice)))
	}
	return renderDashboardPanel(bubbleBoxStyle, strings.Join(lines, "\n"), width)
}

// columnLabel names the trailing time column of a session table.
func columnLabel(showTTL bool) string {
	if showTTL {
		return "TTL left"
	}
	return "Updated"
}

// renderSessionRow formats one session as a table row. Every field comes
// from client-reported data, so it is sanitized before display.
func renderSessionRow(sess transport.SessionSnapshot, ref time.Time, showTTL bool, verbose bool) string {
	code := truncateMiddle(safeTerminalText(sess.Code), 24)
	state := prettifyState(safeTerminalText(sess.State))
	trailing := humanDuration(sessionTrailing(sess, ref, showTTL))

	if verbose {
		candidate := truncateMiddle(safeTerminalText(sess.Candidate), 24)
		if candidate == "" {
			candidate = "-"
		}
		return fmt.Sprintf(
			"%-12s %-12s %-10s %-10s %-12s %s",
			code,
			stateStyle(state),
			formatBytes(sess.Bytes),
			humanDuration(sess.Duration),
			subtleStyle.Render(candidate),
			trailing,
		)
	}

	return fmt.Sprintf(
		"%-12s %-10s %-10s %-10s %s",
		code,
		stateStyle(state),
		formatBytes(sess.Bytes),
		humanDuration(sess.Duration),
		trailing,
	)
}

// renderDebugPanel displays candidate outcomes and recent transfer failures.
func renderDebugPanel(metrics *transport.RelayMetrics, verbose bool, width int) string {
	lines := []string{
		titleStyle.Render("🔍 Debug Information"),
		"",
	}

	// Direct outcomes with percentages
	totalOutcomes := 0
	for _, count := range metrics.DirectOutcomeCount {
		totalOutcomes += count
	}

	if verbose && totalOutcomes > 0 {
		lines = append(lines, "Direct outcomes:")
		for outcome, count := range metrics.DirectOutcomeCount {
			if count > 0 {
				pct := float64(count) / float64(totalOutcomes) * 100
				lines = append(lines, fmt.Sprintf("  %-14s %s (%s)",
					outcome,
					summaryValue(count),
					subtleStyle.Render(fmt.Sprintf("%.1f%%", pct))))
			}
		}
	} else {
		lines = append(lines, fmt.Sprintf("Direct outcomes  %s", summarizeCountMap(metrics.DirectOutcomeCount, 6)))
	}

	if verbose {
		lines = append(lines, "")
		lines = append(lines, "Candidates used:")
		for candidate, count := range metrics.CandidateCount {
			if count > 0 {
				lines = append(lines, fmt.Sprintf("  %-14s %s", candidate, summaryValue(count)))
			}
		}
	} else {
		lines = append(lines, fmt.Sprintf("Candidates used  %s", summarizeCountMap(metrics.CandidateCount, 6)))
	}

	lines = append(lines, "")
	lines = append(lines, fmt.Sprintf("Failure causes   %s", summarizeCountMap(metrics.ErrorCount, 6)))

	if len(metrics.RecentFailures) > 0 {
		lines = append(lines, "")
		lines = append(lines, subtleStyle.Render("Recent failures"))
		maxFailures := 4
		if verbose {
			maxFailures = 8
		}
		for i, sess := range metrics.RecentFailures {
			if i >= maxFailures {
				break
			}
			lines = append(lines, renderFailureRow(sess, metrics.Generated, verbose))
		}
	}

	body := strings.Join(lines, "\n")
	return renderDashboardPanel(bubbleBoxStyle, body, width)
}

// summarizeCountMap renders the top limit buckets as key=count, highest
// count first and ties broken by key so output is stable between refreshes.
func summarizeCountMap(counts map[string]int, limit int) string {
	if len(counts) == 0 {
		return subtleStyle.Render("(none)")
	}
	type bucket struct {
		key   string
		count int
	}
	items := make([]bucket, 0, len(counts))
	for key, count := range counts {
		if count <= 0 {
			continue
		}
		items = append(items, bucket{key: truncateMiddle(safeTerminalText(key), 64), count: count})
	}
	if len(items) == 0 {
		return subtleStyle.Render("(none)")
	}
	sort.Slice(items, func(i, j int) bool {
		if items[i].count == items[j].count {
			return items[i].key < items[j].key
		}
		return items[i].count > items[j].count
	})
	if limit > 0 && len(items) > limit {
		items = items[:limit]
	}
	parts := make([]string, 0, len(items))
	for _, item := range items {
		parts = append(parts, fmt.Sprintf("%s=%s", item.key, summaryValue(item.count)))
	}
	return strings.Join(parts, ", ")
}

// renderFailureRow formats a failed session with its candidate, direct
// outcome, and sanitized error.
func renderFailureRow(sess transport.SessionSnapshot, ref time.Time, verbose bool) string {
	when := humanDuration(sessionTrailing(sess, ref, false))
	code := truncateMiddle(safeTerminalText(sess.Code), 24)
	candidate := truncateMiddle(safeTerminalText(sess.Candidate), 24)
	if candidate == "" {
		candidate = "unknown"
	}
	outcome := truncateMiddle(safeTerminalText(sess.DirectOutcome), 24)
	if outcome == "" {
		outcome = "unknown"
	}
	errMsg := safeTerminalText(sess.Error)
	if errMsg == "" {
		errMsg = "n/a"
	}

	if verbose {
		errMsg = truncateMiddle(errMsg, 80)
		return fmt.Sprintf(
			"%s %s cand=%s outcome=%s\n    error: %s",
			code,
			subtleStyle.Render(when+" ago"),
			candidate,
			outcome,
			errorStyle.Render(errMsg),
		)
	}

	errMsg = truncateMiddle(errMsg, 56)
	return fmt.Sprintf(
		"%s %s cand=%s outcome=%s err=%s",
		code,
		subtleStyle.Render(when+" ago"),
		candidate,
		outcome,
		errMsg,
	)
}

// truncateMiddle shortens v to max bytes by eliding its middle, keeping both
// ends (which make IDs and errors recognizable).
func truncateMiddle(v string, max int) string {
	if max <= 0 || len(v) <= max {
		return v
	}
	if max < 8 {
		return v[:max]
	}
	head := (max - 3) / 2
	tail := max - 3 - head
	return v[:head] + "..." + v[len(v)-tail:]
}

// sessionTrailing returns the remaining TTL or the age since last update,
// measured against the snapshot time ref so rows agree with each other.
func sessionTrailing(sess transport.SessionSnapshot, ref time.Time, showTTL bool) time.Duration {
	if showTTL {
		return sess.TTLRemaining
	}
	if sess.UpdatedAt.IsZero() {
		return 0
	}
	if ref.IsZero() {
		return time.Since(sess.UpdatedAt)
	}
	return ref.Sub(sess.UpdatedAt)
}

// renderErrorPanel displays a sanitized metrics error inside the shared panel width.
func renderErrorPanel(err error, width int) string {
	return renderDashboardPanel(errorBoxStyle, errorStyle.Render("Relay metrics error")+"\n"+safeTerminalText(err.Error()), width)
}

// safeTerminalText strips control and Unicode format characters. That
// covers ANSI escapes and bidi overrides, so text from Redis cannot rewrite
// the operator's terminal or disguise itself.
func safeTerminalText(value string) string {
	return strings.Map(func(r rune) rune {
		if unicode.IsControl(r) || unicode.In(r, unicode.Cf) {
			return -1
		}
		return r
	}, value)
}

// renderFooter shows the refresh time, mode, and key hints.
func renderFooter(updated time.Time, loading bool, verbose bool) string {
	status := fmt.Sprintf("Last updated %s", updated.Format(time.RFC3339))
	if loading {
		status += " • refreshing"
	}
	mode := "compact"
	if verbose {
		mode = "verbose"
	}
	status += fmt.Sprintf(" • Mode: %s • h help • r refresh • q exit", mode)
	return subtleStyle.Render(status)
}

// renderHelp displays operator shortcuts and guidance within the shared panel width.
func renderHelp(width int) string {
	help := []string{
		headerStyle.Render("wormzy operator console - help"),
		"",
		titleStyle.Render("Keyboard Shortcuts"),
		"",
		"  r         Refresh metrics now",
		"  v         Toggle verbose/compact mode",
		"  j/k       Select a live or unresolved session",
		"  x         Terminate the selected rendezvous session",
		"  d         Toggle drain mode for new sessions",
		"  y/n       Confirm or cancel an operator action",
		"  h or ?    Toggle this help screen",
		"  q         Quit dashboard",
		"",
		warningStyle.Render("Control boundaries:"),
		"  • Controls require the same privileged Redis access as this console",
		"  • Drain mode leaves existing transfers alone",
		"  • Removing a session cannot stop an established direct P2P connection",
		"",
		titleStyle.Render("Understanding Metrics"),
		"",
		successStyle.Render("P2P Success Rates:"),
		"  🟢 80%+   Excellent - P2P working great",
		"  🟢 70-80% Good - Healthy P2P rate",
		"  🟡 50-70% Fair - Room for improvement",
		"  🟠 30-50% Poor - P2P struggling",
		"  🔴 <30%   Critical - Investigate immediately",
		"",
		warningStyle.Render("Direct Outcomes:"),
		"  won           Direct P2P connection succeeded",
		"  quic-timeout  Direct attempts timed out → relay fallback",
		"  no-response   No direct candidates available",
		"  noise-failed  QUIC connected but crypto handshake failed",
		"",
		warningStyle.Render("Candidate Types:"),
		"  ice-p2p       Direct path selected by ICE (LAN or NAT traversal)",
		"  ice-relay     Authenticated TURN path selected by ICE",
		"  upnp          Direct path through a temporary router mapping",
		"  reflexive     Public IP from STUN (typical NAT-to-NAT)",
		"  local         LAN address (same network)",
		"  relay         Fallback relay server",
		"  loopback      Local testing only",
		"",
		titleStyle.Render("Optimization Tips"),
		"",
		"  • Same-LAN transfers should normally be P2P via 'ice-p2p' or 'local'",
		"  • Target 70-80% P2P for typical home/mobile scenarios",
		"  • High 'quic-timeout' → increase relay fallback delay",
		"  • High 'no-response' → check STUN servers",
		"  • 'noise-failed' → crypto issue, not NAT problem",
		"",
		subtleStyle.Render("See docs/P2P-OPTIMIZATION-GUIDE.md for detailed tuning"),
		"",
		subtleStyle.Render("Press h or ? to return to dashboard"),
	}
	return renderDashboardPanel(bubbleBoxStyle, strings.Join(help, "\n"), width)
}

// summaryValue renders a count in the summary value style.
func summaryValue(v int) string {
	return summaryValueStyle.Render(fmt.Sprintf("%d", v))
}

// summaryBytes renders a byte total in the summary value style.
func summaryBytes(v int64) string {
	return summaryValueStyle.Render(formatBytes(v))
}

// stateStyle colors a final session state; other states render subtly.
func stateStyle(state string) string {
	switch strings.ToLower(state) {
	case "p2p":
		return successStyle.Render("P2P")
	case "relay":
		return warningStyle.Render("Relay")
	case "failed":
		return errorStyle.Render("Failed")
	default:
		return subtleStyle.Render(state)
	}
}

// prettifyState title-cases a session state for display.
func prettifyState(state string) string {
	switch strings.ToLower(state) {
	case "p2p":
		return "P2P"
	case "relay":
		return "Relay"
	case "failed":
		return "Failed"
	}
	parts := strings.Fields(state)
	for i, part := range parts {
		if len(part) == 0 {
			continue
		}
		parts[i] = strings.ToUpper(part[:1]) + part[1:]
	}
	return strings.Join(parts, " ")
}

// humanDuration renders d compactly at two-unit precision (1d02h, 3m07s).
func humanDuration(d time.Duration) string {
	if d < 0 {
		d = 0
	}
	switch {
	case d >= 24*time.Hour:
		days := d / (24 * time.Hour)
		hours := (d % (24 * time.Hour)) / time.Hour
		return fmt.Sprintf("%dd%02dh", days, hours)
	case d >= time.Hour:
		hours := d / time.Hour
		minutes := (d % time.Hour) / time.Minute
		return fmt.Sprintf("%dh%02dm", hours, minutes)
	case d >= time.Minute:
		minutes := d / time.Minute
		seconds := (d % time.Minute) / time.Second
		return fmt.Sprintf("%dm%02ds", minutes, seconds)
	default:
		seconds := d / time.Second
		return fmt.Sprintf("%ds", seconds)
	}
}

// formatBytes renders b using binary (KiB, MiB, ...) units.
func formatBytes(b int64) string {
	const unit = 1024
	if b < unit {
		return fmt.Sprintf("%d B", b)
	}
	div, exp := int64(unit), 0
	for n := b / unit; n >= unit; n /= unit {
		div *= unit
		exp++
	}
	value := float64(b) / float64(div)
	return fmt.Sprintf("%.1f %ciB", value, "KMGTPE"[exp])
}

var (
	headerStyle       = lipgloss.NewStyle().Foreground(lipgloss.Color("#FFB3C6")).Bold(true)
	titleStyle        = lipgloss.NewStyle().Foreground(lipgloss.Color("#FFD1DC")).Bold(true)
	bubbleBoxStyle    = lipgloss.NewStyle().Border(lipgloss.RoundedBorder()).Padding(0, 1).BorderForeground(lipgloss.Color("#FF9EC4"))
	errorBoxStyle     = lipgloss.NewStyle().Border(lipgloss.DoubleBorder()).BorderForeground(lipgloss.Color("#FF4F8B")).Padding(0, 1)
	summaryValueStyle = lipgloss.NewStyle().Foreground(lipgloss.Color("#5DFFB4")).Bold(true)
	subtleStyle       = lipgloss.NewStyle().Foreground(lipgloss.Color("#C8B5C9"))
	warningStyle      = lipgloss.NewStyle().Foreground(lipgloss.Color("#FF8FA3")).Bold(true)
	errorStyle        = lipgloss.NewStyle().Foreground(lipgloss.Color("#FF4D6D")).Bold(true)
	successStyle      = lipgloss.NewStyle().Foreground(lipgloss.Color("#5DFF8D")).Bold(true)
)
