package main

import (
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/jdefrancesco/wormzy/internal/transport"
)

// TestParseCLI_FlagsInAnyOrder verifies flags work before or after the
// positional argument, so `send --code X file` no longer treats the code as
// the file name.
func TestParseCLI_FlagsInAnyOrder(t *testing.T) {
	tests := []struct {
		name     string
		args     []string
		wantFile string
		wantCode string
		wantErr  bool
	}{
		{name: "code before file", args: []string{"send", "--code", "42-k7m-p9q", "report.pdf"}, wantFile: "report.pdf", wantCode: "42-k7m-p9q"},
		{name: "code after file", args: []string{"send", "report.pdf", "--code", "42-k7m-p9q"}, wantFile: "report.pdf", wantCode: "42-k7m-p9q"},
		{name: "equals form", args: []string{"send", "--code=42-k7m-p9q", "report.pdf"}, wantFile: "report.pdf", wantCode: "42-k7m-p9q"},
		{name: "flags around file", args: []string{"send", "--logs", "report.pdf", "--timeout", "10s"}, wantFile: "report.pdf"},
		{name: "dash-prefixed file after --", args: []string{"send", "--", "-odd-name"}, wantFile: "-odd-name"},
		{name: "two files", args: []string{"send", "a.txt", "b.txt"}, wantErr: true},
		{name: "no file", args: []string{"send", "--logs"}, wantErr: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var opt options
			var err error
			_ = captureStdout(t, func() { opt, err = parseCLI(tt.args) })
			if tt.wantErr {
				if err == nil {
					t.Fatalf("parseCLI(%v) succeeded; want error", tt.args)
				}
				return
			}
			if err != nil || opt.File != tt.wantFile || opt.Code != tt.wantCode {
				t.Fatalf("parseCLI(%v) = file %q code %q, %v; want %q %q", tt.args, opt.File, opt.Code, err, tt.wantFile, tt.wantCode)
			}
		})
	}
}

// TestParseCLI_ReceiveAcceptsTypedCode verifies receive aliases and a code
// typed as separate words.
func TestParseCLI_ReceiveAcceptsTypedCode(t *testing.T) {
	tests := []struct {
		args []string
		want string
	}{
		{[]string{"recv", "42-k7m-p9q"}, "42-k7m-p9q"},
		{[]string{"receive", "42", "k7m", "p9q"}, "42-k7m-p9q"},
		{[]string{"rx", "--download-dir", "/tmp", "42-k7m-p9q"}, "42-k7m-p9q"},
		{[]string{"get", "42-k7m-p9q", "--logs"}, "42-k7m-p9q"},
	}
	for _, tt := range tests {
		t.Run(strings.Join(tt.args, " "), func(t *testing.T) {
			opt, err := parseCLI(tt.args)
			if err != nil || opt.Mode != "recv" || opt.Code != tt.want {
				t.Fatalf("parseCLI = mode %q code %q, %v; want recv %q", opt.Mode, opt.Code, err, tt.want)
			}
		})
	}
	if _, err := parseCLI([]string{"recv", "--code", "42-k7m-p9q", "extra"}); err == nil {
		t.Fatal("accepted a positional code alongside --code")
	}
}

// TestParseCLI_SendAliasAndClipboardFlag verifies tx and --no-clipboard.
func TestParseCLI_SendAliasAndClipboardFlag(t *testing.T) {
	opt, err := parseCLI([]string{"tx", "report.pdf", "--no-clipboard"})
	if err != nil || opt.Mode != "send" || !opt.NoClipboard {
		t.Fatalf("parseCLI = %+v, %v; want send with clipboard disabled", opt, err)
	}
}

// TestClipboardReporter_CopiesCodeOnce verifies only the published code is
// copied, and only once.
func TestClipboardReporter_CopiesCodeOnce(t *testing.T) {
	copied := make(chan string, 4)
	notified := make(chan struct{}, 4)
	reporter := &clipboardReporter{
		copy:     func(code string) error { copied <- code; return nil },
		onCopied: func() { notified <- struct{}{} },
	}
	reporter.Stage(transport.StageTransfer, transport.StageStateRunning, "code 1-222-222")
	reporter.Stage(transport.StageRendezvous, transport.StageStateRunning, "dialing relay")
	reporter.Stage(transport.StageRendezvous, transport.StageStateRunning, "code 42-k7m-p9q")
	reporter.Stage(transport.StageRendezvous, transport.StageStateRunning, "code 43-k7m-p9q")
	select {
	case <-notified:
	case <-time.After(2 * time.Second):
		t.Fatal("onCopied was not called")
	}
	if got := <-copied; got != "42-k7m-p9q" {
		t.Fatalf("copied %q; want 42-k7m-p9q", got)
	}
	if len(copied) != 0 {
		t.Fatalf("copied %d extra codes", len(copied))
	}
}

// TestClipboardReporter_LogsFailure verifies a missing clipboard tool is
// reported in the logs instead of being silently dropped.
func TestClipboardReporter_LogsFailure(t *testing.T) {
	logged := make(chan error, 1)
	reporter := &clipboardReporter{
		copy:     func(string) error { return errNoClipboardTool },
		onCopied: func() { t.Error("onCopied called after a failed copy") },
		logf: func(_ string, args ...any) {
			err, _ := args[0].(error)
			logged <- err
		},
	}
	reporter.Stage(transport.StageRendezvous, transport.StageStateRunning, "code 42-k7m-p9q")
	select {
	case err := <-logged:
		if !errors.Is(err, errNoClipboardTool) {
			t.Fatalf("logged %v; want %v", err, errNoClipboardTool)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("clipboard failure was not logged")
	}
}
