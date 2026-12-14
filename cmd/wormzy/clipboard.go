package main

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"runtime"
	"strings"
	"sync"
	"time"

	"github.com/jdefrancesco/wormzy/internal/transport"
)

// Clipboard support copies the sender's pairing code so it can be pasted
// straight into chat. It runs the platform clipboard tool with a fixed
// command line and passes the code on stdin, never as an argument, so the
// code does not show up in process listings. Codes are single-use, so one
// left in clipboard history is useless once the session ends.
const clipboardTimeout = 2 * time.Second

var errNoClipboardTool = errors.New("no clipboard tool found")

// clipboardCommand is one clipboard tool invocation.
type clipboardCommand struct {
	name string
	args []string
}

// clipboardCommands lists the clipboard tools to try on this platform, best
// first.
func clipboardCommands() []clipboardCommand {
	switch runtime.GOOS {
	case "darwin":
		return []clipboardCommand{{name: "pbcopy"}}
	case "windows":
		return []clipboardCommand{{name: "clip"}}
	}
	var commands []clipboardCommand
	if os.Getenv("WAYLAND_DISPLAY") != "" {
		commands = append(commands, clipboardCommand{name: "wl-copy"})
	}
	if os.Getenv("DISPLAY") != "" {
		commands = append(commands,
			clipboardCommand{name: "xclip", args: []string{"-selection", "clipboard"}},
			clipboardCommand{name: "xsel", args: []string{"--clipboard", "--input"}},
		)
	}
	return commands
}

// copyToClipboard writes text with the first clipboard tool that works.
func copyToClipboard(ctx context.Context, text string) error {
	err := errNoClipboardTool
	for _, command := range clipboardCommands() {
		path, lookErr := exec.LookPath(command.name)
		if lookErr != nil {
			continue
		}
		if err = runClipboardCommand(ctx, path, command.args, text); err == nil {
			return nil
		}
	}
	return err
}

// runClipboardCommand runs one clipboard tool with text on stdin.
func runClipboardCommand(ctx context.Context, path string, args []string, text string) error {
	ctx, cancel := context.WithTimeout(ctx, clipboardTimeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, path, args...) // #nosec G204 -- fixed tool names and arguments; the code goes on stdin.
	cmd.Stdin = strings.NewReader(text)
	if err := cmd.Run(); err != nil {
		return fmt.Errorf("%s: %w", path, err)
	}
	return nil
}

// clipboardReporter copies the first pairing code it sees. Copying runs in
// the background so a slow clipboard tool never delays the transfer.
type clipboardReporter struct {
	copy     func(string) error
	onCopied func()
	logf     func(format string, args ...any)
	once     sync.Once
}

// newClipboardReporter returns a reporter that copies the pairing code and
// calls onCopied on success; failures go to logf.
func newClipboardReporter(ctx context.Context, onCopied func(), logf func(string, ...any)) *clipboardReporter {
	return &clipboardReporter{
		copy:     func(code string) error { return copyToClipboard(ctx, code) },
		onCopied: onCopied,
		logf:     logf,
	}
}

// Logf ignores transport logs.
func (r *clipboardReporter) Logf(string, ...any) {}

// Stage copies the pairing code once it is published.
func (r *clipboardReporter) Stage(stage transport.Stage, _ transport.StageState, detail string) {
	code, ok := pairingCodeFromStage(stage, detail)
	if !ok {
		return
	}
	r.once.Do(func() {
		go func() {
			if err := r.copy(code); err != nil {
				if r.logf != nil {
					r.logf("pairing code not copied to clipboard: %v", err)
				}
				return
			}
			if r.onCopied != nil {
				r.onCopied()
			}
		}()
	})
}

// pairingCodeFromStage extracts the code from a "code <code>" rendezvous
// stage detail, the one place the transport publishes it.
func pairingCodeFromStage(stage transport.Stage, detail string) (string, bool) {
	if stage != transport.StageRendezvous {
		return "", false
	}
	code, ok := strings.CutPrefix(detail, "code ")
	code = strings.TrimSpace(code)
	return code, ok && code != ""
}
