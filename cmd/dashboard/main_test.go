package main

import (
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	tea "github.com/charmbracelet/bubbletea"
	"github.com/charmbracelet/x/ansi"

	"github.com/jdefrancesco/wormzy/internal/transport"
)

func TestRenderServicePanel_ShowsServerActivity(t *testing.T) {
	metrics := &transport.RelayMetrics{
		RedisLatency: 2 * time.Millisecond,
		Services: []transport.ServiceSnapshot{
			{Name: "mailbox", Online: true, Uptime: time.Hour, Requests: 42, ActiveRequests: 2, RequestErrors: 1},
			{Name: "relay", Online: true, Uptime: 2 * time.Hour, ActiveConnections: 3, WaitingPeers: 1, ActivePairs: 1, BytesRelayed: 8192},
		},
	}

	got := renderServicePanel(metrics, 100)
	for _, want := range []string{"Server status", "mailbox", "relay", "42 requests", "3 connections", "8.0 KiB", "Redis"} {
		if !strings.Contains(got, want) {
			t.Fatalf("service panel missing %q:\n%s", want, got)
		}
	}
}

// TestDashboardModel_UniformPanelWidths checks every border in populated, empty, help, and error views.
func TestDashboardModel_UniformPanelWidths(t *testing.T) {
	now := time.Date(2026, time.October, 9, 12, 0, 0, 0, time.UTC)
	metrics := &transport.RelayMetrics{
		Generated: now,
		Services: []transport.ServiceSnapshot{
			{Name: "mailbox", Online: true, Requests: 42},
			{Name: "relay", Online: true, ActiveConnections: 12345, CompletedPairs: 12345,
				LastError: strings.Repeat("long-token", 20)},
		},
		Active:             []transport.SessionSnapshot{{Code: "m-active01", State: "waiting", Candidate: "ice-p2p"}},
		Recent:             []transport.SessionSnapshot{{Code: "m-recent01", State: "P2P", Candidate: "ice-p2p"}},
		RecentFailures:     []transport.SessionSnapshot{{Code: "m-failed01", Error: strings.Repeat("failure", 20)}},
		DirectOutcomeCount: map[string]int{"won": 2},
		CandidateCount:     map[string]int{"ice-p2p": 2},
		ErrorCount:         map[string]int{"transfer": 1},
	}
	for _, terminalWidth := range []int{0, 160, 100, 80, 50, 20, 6} {
		for _, scenario := range []string{"verbose", "compact", "empty", "help", "error", "error-only", "confirmation"} {
			t.Run(fmt.Sprintf("%s/%d", scenario, terminalWidth), func(t *testing.T) {
				model := dashboardModel{width: terminalWidth, metrics: metrics, verbose: true}
				switch scenario {
				case "compact":
					model.verbose = false
				case "empty":
					model.metrics = &transport.RelayMetrics{Generated: now}
				case "help":
					model.showHelp = true
				case "error":
					model.err = errors.New(strings.Repeat("unbrokenerror", 20))
				case "error-only":
					model.metrics = nil
					model.err = errors.New(strings.Repeat("unbrokenerror", 20))
				case "confirmation":
					model.pending = &controlAction{kind: controlTerminate, label: "m-active01"}
				}
				view := ansi.Strip(model.View())
				wantWidth := 100
				if terminalWidth > 0 && terminalWidth < wantWidth {
					wantWidth = terminalWidth
				}
				borders := 0
				for _, line := range strings.Split(view, "\n") {
					if !strings.HasPrefix(line, "╭") && !strings.HasPrefix(line, "╰") &&
						!strings.HasPrefix(line, "│") && !strings.HasPrefix(line, "╔") &&
						!strings.HasPrefix(line, "╚") && !strings.HasPrefix(line, "║") {
						continue
					}
					got := ansi.StringWidth(line)
					if got != wantWidth {
						t.Fatalf("border width = %d; want %d: %q", got, wantWidth, line)
					}
					if !strings.HasSuffix(line, "╮") && !strings.HasSuffix(line, "╯") &&
						!strings.HasSuffix(line, "│") && !strings.HasSuffix(line, "╗") &&
						!strings.HasSuffix(line, "╝") && !strings.HasSuffix(line, "║") {
						t.Fatalf("missing right border: %q", line)
					}
					if strings.HasPrefix(line, "╭") || strings.HasPrefix(line, "╔") {
						borders++
					}
				}
				wantPanels := 6
				if scenario == "help" || scenario == "error-only" {
					wantPanels = 1
				} else if scenario == "error" {
					wantPanels++
				}
				if borders != wantPanels {
					t.Fatalf("found %d panels; want %d", borders, wantPanels)
				}
			})
		}
	}
}

// TestDashboardModel_TinyTerminal shows a resize prompt when panel frames cannot fit.
func TestDashboardModel_TinyTerminal(t *testing.T) {
	for width := 1; width < 6; width++ {
		t.Run(fmt.Sprint(width), func(t *testing.T) {
			model := dashboardModel{width: width, metrics: &transport.RelayMetrics{}}
			view := model.View()
			if strings.ReplaceAll(view, "\n", "") != "Widen the terminal to view the dashboard." {
				t.Fatalf("unexpected resize prompt: %q", view)
			}
			for _, line := range strings.Split(view, "\n") {
				if ansi.StringWidth(line) > width {
					t.Fatalf("prompt exceeds terminal width %d: %q", width, line)
				}
			}
		})
	}
}

func TestDashboardModel_RequiresConfirmationForControls(t *testing.T) {
	model := dashboardModel{
		metrics: &transport.RelayMetrics{
			Active: []transport.SessionSnapshot{{ID: "internal-session-id", Code: "m-active01"}},
		},
	}

	updated, _ := model.Update(keyMsg("x"))
	afterTerminate := updated.(dashboardModel)
	if afterTerminate.pending == nil || afterTerminate.pending.kind != controlTerminate ||
		afterTerminate.pending.code != "internal-session-id" || afterTerminate.pending.label != "m-active01" {
		t.Fatalf("terminate action was not staged: %+v", afterTerminate.pending)
	}
	updated, _ = afterTerminate.Update(keyMsg("n"))
	if afterCancel := updated.(dashboardModel); afterCancel.pending != nil {
		t.Fatalf("cancel left pending action: %+v", afterCancel.pending)
	}

	updated, _ = model.Update(keyMsg("d"))
	afterDrain := updated.(dashboardModel)
	if afterDrain.pending == nil || afterDrain.pending.kind != controlDrain || !afterDrain.pending.draining {
		t.Fatalf("drain action was not staged: %+v", afterDrain.pending)
	}
}

func keyMsg(key string) tea.KeyMsg {
	return tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune(key)}
}

func TestSafeTerminalText_StripsControlAndFormatRunes(t *testing.T) {
	got := safeTerminalText("ok\x1b[31m\u202ebad")
	if got != "ok[31mbad" {
		t.Fatalf("safeTerminalText = %q; want %q", got, "ok[31mbad")
	}
}

// TestRenderHelpDescribesCurrentCandidates keeps operator guidance aligned with telemetry labels.
func TestRenderHelpDescribesCurrentCandidates(t *testing.T) {
	got := renderHelp(100)
	for _, want := range []string{"ice-p2p", "ice-relay", "upnp", "normally be P2P"} {
		if !strings.Contains(got, want) {
			t.Fatalf("help missing %q:\n%s", want, got)
		}
	}
}
