package main

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"

	"github.com/jdefrancesco/wormzy/internal/transport"
)

// Team configuration
//
// Settings resolve in this order: command-line flag, then environment
// variable, then config file, then built-in default.
//
// Config files hold "key = value" lines; "#" starts a comment. The system
// file (/etc/wormzy/config) carries team defaults and the user file
// (~/.config/wormzy/config, or $WORMZY_CONFIG) overrides it key by key:
//
//	relay        = https://relay.example.com
//	relay_pin    = <base64 SHA-256 of the mailbox SPKI>
//	turn         = turn:user:pass@turn.example.com:3478?transport=udp
//	download_dir = ~/Downloads
//	upnp         = false
//	clipboard    = false
//
// Unknown keys are errors so a typo never silently falls back to a default,
// and world-writable files are refused because they could redirect traffic.
const (
	configFileName      = "config"
	legacyRelayFileName = "relay"
	systemConfigDir     = "/etc/wormzy"
	maxConfigFileSize   = 64 << 10
	worldWritablePerm   = 0o002
	envConfigPath       = "WORMZY_CONFIG"
	envRelayURL         = "WORMZY_RELAY_URL"
	envRelay            = "WORMZY_RELAY"
	envRelayPin         = "WORMZY_RELAY_PIN"
	envTURNURLs         = "WORMZY_TURN_URLS"
	envUPnP             = "WORMZY_UPNP"
	envClipboard        = "WORMZY_CLIPBOARD"
	defaultDownloadDir  = "."
)

// teamConfig holds settings read from config files.
type teamConfig struct {
	Relay       string
	RelayPin    string
	TURN        string
	DownloadDir string
	NoUPnP      bool
	NoClipboard bool
	// Sources lists the files that were loaded, for `wormzy info`.
	Sources []string
}

// resolveSettings fills options left unset on the command line from the
// environment, the config files, and built-in defaults.
func resolveSettings(opt options, cfg teamConfig) (options, error) {
	relay, err := resolveRelay(opt.Relay, cfg)
	if err != nil {
		return options{}, err
	}
	resolved := opt
	resolved.Relay = relay
	resolved.TURN = firstNonEmpty(opt.TURN, os.Getenv(envTURNURLs), cfg.TURN)
	resolved.RelayPin = firstNonEmpty(opt.RelayPin, os.Getenv(envRelayPin), cfg.RelayPin)
	resolved.NoUPnP = opt.NoUPnP || envDisabled(envUPnP) || cfg.NoUPnP
	resolved.NoClipboard = opt.NoClipboard || envDisabled(envClipboard) || cfg.NoClipboard
	if resolved.Mode == "recv" {
		dir, err := expandHome(firstNonEmpty(opt.DownloadDir, cfg.DownloadDir, defaultDownloadDir))
		if err != nil {
			return options{}, err
		}
		resolved.DownloadDir = dir
	}
	return resolved, nil
}

// resolveRelay determines the mailbox endpoint. A leftover relay file from
// an older Wormzy is an error rather than a silent switch to the public
// default, which would send a team's sessions to a different mailbox.
func resolveRelay(flagValue string, cfg teamConfig) (string, error) {
	if relay := firstNonEmpty(flagValue, os.Getenv(envRelayURL), os.Getenv(envRelay), cfg.Relay); relay != "" {
		return relay, nil
	}
	for _, dir := range configDirs() {
		legacy := filepath.Join(dir, legacyRelayFileName)
		if _, err := os.Stat(legacy); err == nil {
			return "", fmt.Errorf("found %s from an older Wormzy; move its URL into %s as `relay = <url>` and delete it",
				legacy, filepath.Join(dir, configFileName))
		}
	}
	return transport.DefaultRelay(), nil
}

// loadTeamConfig reads the system config, then the user config, with later
// files overriding earlier ones key by key. A missing file is skipped unless
// $WORMZY_CONFIG names it explicitly.
func loadTeamConfig() (teamConfig, error) {
	cfg := teamConfig{}
	explicit := os.Getenv(envConfigPath)
	for _, path := range configFiles(explicit) {
		next, err := loadConfigFile(path, cfg)
		if errors.Is(err, fs.ErrNotExist) && path != explicit {
			continue
		}
		if err != nil {
			return teamConfig{}, fmt.Errorf("load config: %w", err)
		}
		cfg = next
	}
	return cfg, nil
}

// configFiles lists config files from lowest to highest precedence. An
// explicit path replaces the user config file.
func configFiles(explicit string) []string {
	var files []string
	if runtime.GOOS != "windows" {
		files = append(files, filepath.Join(systemConfigDir, configFileName))
	}
	if explicit != "" {
		return append(files, explicit)
	}
	if user := userConfigDir(); user != "" {
		files = append(files, filepath.Join(user, configFileName))
	}
	return files
}

// configDirs lists config directories from lowest to highest precedence.
func configDirs() []string {
	var dirs []string
	if runtime.GOOS != "windows" {
		dirs = append(dirs, systemConfigDir)
	}
	if user := userConfigDir(); user != "" {
		dirs = append(dirs, user)
	}
	return dirs
}

// userConfigDir returns $XDG_CONFIG_HOME/wormzy, or ~/.config/wormzy, or the
// platform config directory on Windows.
func userConfigDir() string {
	if xdg := os.Getenv("XDG_CONFIG_HOME"); xdg != "" {
		return filepath.Join(xdg, "wormzy")
	}
	if runtime.GOOS == "windows" {
		if dir, err := os.UserConfigDir(); err == nil {
			return filepath.Join(dir, "wormzy")
		}
		return ""
	}
	if home, err := os.UserHomeDir(); err == nil {
		return filepath.Join(home, ".config", "wormzy")
	}
	return ""
}

// loadConfigFile parses one config file on top of base.
func loadConfigFile(path string, base teamConfig) (teamConfig, error) {
	file, err := os.Open(path) // #nosec G304 -- one of the invoking user's own config search paths.
	if err != nil {
		return teamConfig{}, err
	}
	defer file.Close()
	info, err := file.Stat()
	if err != nil {
		return teamConfig{}, fmt.Errorf("read %s: %w", path, err)
	}
	if runtime.GOOS != "windows" && info.Mode().Perm()&worldWritablePerm != 0 {
		return teamConfig{}, fmt.Errorf("refusing %s: it is world-writable (run: chmod o-w %s)", path, path)
	}
	cfg, err := parseTeamConfig(io.LimitReader(file, maxConfigFileSize), path, base)
	if err != nil {
		return teamConfig{}, err
	}
	cfg.Sources = append(append([]string(nil), base.Sources...), path)
	return cfg, nil
}

// parseTeamConfig applies "key = value" lines from r on top of base.
func parseTeamConfig(r io.Reader, source string, base teamConfig) (teamConfig, error) {
	cfg := base
	scanner := bufio.NewScanner(r)
	for line := 1; scanner.Scan(); line++ {
		text := strings.TrimSpace(scanner.Text())
		if text == "" || strings.HasPrefix(text, "#") {
			continue
		}
		key, value, found := strings.Cut(text, "=")
		if !found {
			return teamConfig{}, fmt.Errorf("%s:%d: expected `key = value`", source, line)
		}
		next, err := applyConfigValue(cfg, strings.ToLower(strings.TrimSpace(key)), unquote(strings.TrimSpace(value)))
		if err != nil {
			return teamConfig{}, fmt.Errorf("%s:%d: %w", source, line, err)
		}
		cfg = next
	}
	if err := scanner.Err(); err != nil {
		return teamConfig{}, fmt.Errorf("read %s: %w", source, err)
	}
	return cfg, nil
}

// applyConfigValue returns cfg with one setting changed.
func applyConfigValue(cfg teamConfig, key, value string) (teamConfig, error) {
	switch key {
	case "relay":
		cfg.Relay = value
	case "relay_pin":
		cfg.RelayPin = value
	case "turn":
		cfg.TURN = value
	case "download_dir":
		cfg.DownloadDir = value
	case "upnp", "clipboard":
		enabled, err := strconv.ParseBool(value)
		if err != nil {
			return teamConfig{}, fmt.Errorf("%s must be true or false, not %q", key, value)
		}
		if key == "upnp" {
			cfg.NoUPnP = !enabled
		} else {
			cfg.NoClipboard = !enabled
		}
	default:
		return teamConfig{}, fmt.Errorf("unknown setting %q (known: relay, relay_pin, turn, download_dir, upnp, clipboard)", key)
	}
	return cfg, nil
}

// unquote strips one pair of matching double quotes.
func unquote(value string) string {
	if len(value) >= 2 && value[0] == '"' && value[len(value)-1] == '"' {
		return value[1 : len(value)-1]
	}
	return value
}

// expandHome replaces a leading "~/" with the user's home directory.
func expandHome(path string) (string, error) {
	if path != "~" && !strings.HasPrefix(path, "~/") && !strings.HasPrefix(path, "~"+string(filepath.Separator)) {
		return path, nil
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return "", fmt.Errorf("expand %s: %w", path, err)
	}
	return filepath.Join(home, path[1:]), nil
}

// firstNonEmpty returns the first non-blank value.
func firstNonEmpty(values ...string) string {
	for _, value := range values {
		if strings.TrimSpace(value) != "" {
			return strings.TrimSpace(value)
		}
	}
	return ""
}

// envDisabled reports whether an environment variable explicitly turns a
// feature off.
func envDisabled(name string) bool {
	switch strings.ToLower(strings.TrimSpace(os.Getenv(name))) {
	case "0", "false", "no", "off", "disabled":
		return true
	default:
		return false
	}
}

// upnpDisabledByEnv reports whether WORMZY_UPNP explicitly disables UPnP.
func upnpDisabledByEnv() bool {
	return envDisabled(envUPnP)
}

// effectiveTURNServers returns configured TURN servers or relay-derived defaults.
func effectiveTURNServers(flagValue, relayAddr string) []string {
	if turns := resolveTURNServers(flagValue); len(turns) > 0 {
		return turns
	}
	return transport.DefaultTURNServers(relayAddr)
}

// resolveTURNServers parses and deduplicates TURN servers from the flag
// value or, when it is empty, the environment.
func resolveTURNServers(flagValue string) []string {
	raw := firstNonEmpty(flagValue, os.Getenv(envTURNURLs))
	if raw == "" {
		return nil
	}
	// Accept comma, semicolon, or whitespace separated lists.
	parts := strings.FieldsFunc(raw, func(r rune) bool {
		switch r {
		case ',', ';', ' ', '\n', '\t':
			return true
		default:
			return false
		}
	})
	out := make([]string, 0, len(parts))
	seen := make(map[string]struct{}, len(parts))
	for _, part := range parts {
		if _, ok := seen[part]; ok {
			continue
		}
		seen[part] = struct{}{}
		out = append(out, part)
	}
	return out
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

// applyTeamSettings loads config files and resolves settings for the
// commands that talk to a mailbox.
func applyTeamSettings(opt options) (options, error) {
	switch opt.Mode {
	case "send", "recv", "info":
	default:
		return opt, nil
	}
	cfg, err := loadTeamConfig()
	if err != nil {
		return options{}, err
	}
	resolved, err := resolveSettings(opt, cfg)
	if err != nil {
		return options{}, err
	}
	resolved.ConfigSources = cfg.Sources
	return resolved, nil
}

// formatConfigSources lists loaded config files for `wormzy info`.
func formatConfigSources(sources []string) string {
	if len(sources) == 0 {
		return "(none)"
	}
	return strings.Join(sources, ", ")
}
