package main

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

// isolateConfig points every config search path at fresh temp directories
// and clears related environment variables. It returns the user config dir.
func isolateConfig(t *testing.T) string {
	t.Helper()
	xdg := t.TempDir()
	t.Setenv("XDG_CONFIG_HOME", xdg)
	t.Setenv("HOME", t.TempDir())
	for _, name := range []string{envConfigPath, envRelayURL, envRelay, envRelayPin, envTURNURLs, envUPnP, envClipboard} {
		t.Setenv(name, "")
	}
	dir := filepath.Join(xdg, "wormzy")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatalf("mkdir: %v", err)
	}
	return dir
}

// skipIfSystemConfig skips tests on machines with a real /etc/wormzy, whose
// contents would leak into results.
func skipIfSystemConfig(t *testing.T) {
	t.Helper()
	if _, err := os.Stat(systemConfigDir); err == nil {
		t.Skipf("%s exists on this machine", systemConfigDir)
	}
}

// TestParseTeamConfig_ParsesAndRejects verifies every key, comments, quotes,
// and actionable errors for typos and bad values.
func TestParseTeamConfig_ParsesAndRejects(t *testing.T) {
	input := `# team defaults
relay = "https://relay.example.com"
relay_pin = abc=
turn = turn:a@t.example.com:3478, turn:b@t.example.com:3478
download_dir = ~/Downloads
UPNP = false
clipboard = false
`
	cfg, err := parseTeamConfig(strings.NewReader(input), "test", teamConfig{})
	if err != nil {
		t.Fatalf("parseTeamConfig: %v", err)
	}
	want := teamConfig{
		Relay:       "https://relay.example.com",
		RelayPin:    "abc=",
		TURN:        "turn:a@t.example.com:3478, turn:b@t.example.com:3478",
		DownloadDir: "~/Downloads",
		NoUPnP:      true,
		NoClipboard: true,
	}
	if cfg.Relay != want.Relay || cfg.RelayPin != want.RelayPin || cfg.TURN != want.TURN ||
		cfg.DownloadDir != want.DownloadDir || cfg.NoUPnP != want.NoUPnP || cfg.NoClipboard != want.NoClipboard {
		t.Fatalf("parsed %+v; want %+v", cfg, want)
	}

	for name, bad := range map[string]string{
		"typo key":     "rely = https://x",
		"missing =":    "relay https://x",
		"bad boolean":  "clipboard = no",
		"unknown bool": "upnp = sometimes",
	} {
		t.Run(name, func(t *testing.T) {
			_, err := parseTeamConfig(strings.NewReader(bad), "team.conf", teamConfig{})
			if err == nil || !strings.Contains(err.Error(), "team.conf:1:") {
				t.Fatalf("error = %v; want one pointing at team.conf:1", err)
			}
		})
	}
}

// TestResolveSettings_Precedence verifies flag > environment > config file >
// default for each setting.
func TestResolveSettings_Precedence(t *testing.T) {
	isolateConfig(t)
	cfg := teamConfig{Relay: "https://config.example.com", RelayPin: "config-pin", DownloadDir: "/config/dir"}

	got, err := resolveSettings(options{Mode: "recv"}, cfg)
	if err != nil || got.Relay != cfg.Relay || got.RelayPin != "config-pin" || got.DownloadDir != "/config/dir" {
		t.Fatalf("config values not applied: %+v, %v", got, err)
	}

	t.Setenv(envRelayURL, "https://env.example.com")
	t.Setenv(envRelayPin, "env-pin")
	got, _ = resolveSettings(options{Mode: "recv"}, cfg)
	if got.Relay != "https://env.example.com" || got.RelayPin != "env-pin" {
		t.Fatalf("environment did not override config: %+v", got)
	}

	got, _ = resolveSettings(options{Mode: "recv", Relay: "https://flag.example.com", RelayPin: "flag-pin", DownloadDir: "/flag"}, cfg)
	if got.Relay != "https://flag.example.com" || got.RelayPin != "flag-pin" || got.DownloadDir != "/flag" {
		t.Fatalf("flags did not override: %+v", got)
	}

	t.Setenv(envClipboard, "0")
	if got, _ = resolveSettings(options{Mode: "send"}, teamConfig{}); !got.NoClipboard {
		t.Fatal("WORMZY_CLIPBOARD=0 did not disable the clipboard")
	}
}

// TestLoadTeamConfig_UserFileAndSafety verifies the user file loads, a
// world-writable file is refused, and an explicit missing path is an error.
func TestLoadTeamConfig_UserFileAndSafety(t *testing.T) {
	skipIfSystemConfig(t)
	dir := isolateConfig(t)
	path := filepath.Join(dir, configFileName)
	if err := os.WriteFile(path, []byte("relay = https://team.example.com\n"), 0o600); err != nil {
		t.Fatalf("write config: %v", err)
	}
	cfg, err := loadTeamConfig()
	if err != nil || cfg.Relay != "https://team.example.com" || len(cfg.Sources) != 1 || cfg.Sources[0] != path {
		t.Fatalf("loadTeamConfig = %+v, %v", cfg, err)
	}

	if runtime.GOOS != "windows" {
		if err := os.Chmod(path, 0o666); err != nil {
			t.Fatalf("chmod: %v", err)
		}
		if _, err := loadTeamConfig(); err == nil || !strings.Contains(err.Error(), "world-writable") {
			t.Fatalf("world-writable config error = %v", err)
		}
	}

	t.Setenv(envConfigPath, filepath.Join(dir, "missing"))
	if _, err := loadTeamConfig(); err == nil {
		t.Fatal("a missing explicit WORMZY_CONFIG was ignored")
	}
}

// TestResolveRelay_LegacyFileIsNotSilentlyIgnored verifies an old relay file
// stops the run instead of quietly switching to the public mailbox.
func TestResolveRelay_LegacyFileIsNotSilentlyIgnored(t *testing.T) {
	skipIfSystemConfig(t)
	dir := isolateConfig(t)
	if err := os.WriteFile(filepath.Join(dir, legacyRelayFileName), []byte("https://old.example.com\n"), 0o600); err != nil {
		t.Fatalf("write legacy file: %v", err)
	}
	if _, err := resolveRelay("", teamConfig{}); err == nil || !strings.Contains(err.Error(), "relay = <url>") {
		t.Fatalf("legacy relay error = %v; want migration guidance", err)
	}
	if relay, err := resolveRelay("", teamConfig{Relay: "https://new.example.com"}); err != nil || relay != "https://new.example.com" {
		t.Fatalf("configured relay = %q, %v", relay, err)
	}
}

// TestExpandHome verifies "~" handling for download_dir.
func TestExpandHome(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	for input, want := range map[string]string{
		"~":           home,
		"~/Downloads": filepath.Join(home, "Downloads"),
		"/abs/path":   "/abs/path",
		"rel/~/path":  "rel/~/path",
	} {
		if got, err := expandHome(input); err != nil || got != want {
			t.Errorf("expandHome(%q) = %q, %v; want %q", input, got, err, want)
		}
	}
}
