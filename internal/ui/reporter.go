package ui

import (
	"fmt"

	tea "github.com/charmbracelet/bubbletea"

	"github.com/jdefrancesco/wormzy/internal/transport"
)

// Reporter dispatches transport updates into the Bubble Tea program.
type Reporter struct {
	prog *tea.Program
}

// NewReporter returns a transport.Reporter that streams messages into prog.
func NewReporter(prog *tea.Program) *Reporter {
	return &Reporter{prog: prog}
}

// Logf forwards a formatted log line to the UI. Program.Send is safe for
// concurrent use, so transport goroutines may call this freely.
func (r *Reporter) Logf(format string, args ...any) {
	if r == nil || r.prog == nil {
		return
	}
	r.prog.Send(logMsg{text: fmt.Sprintf(format, args...)})
}

// Stage forwards a stage transition to the UI.
func (r *Reporter) Stage(stage transport.Stage, state transport.StageState, detail string) {
	if r == nil || r.prog == nil {
		return
	}
	r.prog.Send(stageMsg{stage: stage, state: state, detail: detail})
}
