package transport

import (
	"context"
	"encoding/json"
	"fmt"
	"math"
	"sort"
	"strings"
	"time"

	"github.com/redis/go-redis/v9"
)

const (
	defaultMetricsPrefix = "wormzy"
	maxActiveSessions    = 12
	maxRecentSessions    = 12
	maxRecentFailures    = 8
)

// MetricsCollector provides aggregated relay/session metrics out of Redis.
type MetricsCollector struct {
	client *redis.Client
	prefix string
}

// RelayMetrics captures system-wide counters plus representative session slices.
type RelayMetrics struct {
	Generated          time.Time
	RedisLatency       time.Duration
	Control            OperatorControl
	Services           []ServiceSnapshot
	TotalSessions      int
	ActiveSessions     int
	WaitingForSender   int
	WaitingForReceiver int
	CompletedSessions  int
	FailedSessions     int
	P2PTransfers       int
	RelayTransfers     int
	TotalBytes         int64
	AvgDuration        time.Duration
	AvgThroughputMBps  float64
	DirectOutcomeCount map[string]int
	CandidateCount     map[string]int
	ErrorCount         map[string]int
	Active             []SessionSnapshot
	Recent             []SessionSnapshot
	RecentFailures     []SessionSnapshot
}

// OperatorControl is the global intake state shared by the mailbox, relay, and
// privileged dashboard.
type OperatorControl struct {
	Draining  bool
	UpdatedAt time.Time
	UpdatedBy string
}

// ServiceSnapshot is the last heartbeat and activity counters for one server
// process. Counters cover the current process lifetime.
type ServiceSnapshot struct {
	Name              string
	Online            bool
	Draining          bool
	StartedAt         time.Time
	UpdatedAt         time.Time
	Uptime            time.Duration
	Requests          uint64
	RequestErrors     uint64
	ActiveRequests    int64
	Connections       uint64
	ActiveConnections int64
	WaitingPeers      int
	ActivePairs       int64
	CompletedPairs    uint64
	BytesRelayed      int64
	Errors            uint64
	LastError         string
}

// SessionSnapshot summarizes a single rendezvous session for dashboards.
type SessionSnapshot struct {
	ID            string
	Code          string
	Mode          string
	State         string
	Transport     string
	Candidate     string
	DirectOutcome string
	DirectSummary string
	Bytes         int64
	Duration      time.Duration
	Completed     bool
	Error         string
	CreatedAt     time.Time
	UpdatedAt     time.Time
	ExpiresAt     time.Time
	TTLRemaining  time.Duration
	HasSender     bool
	HasReceiver   bool
}

// NewMetricsCollector connects to redisURL and prepares to scan the given prefix.
func NewMetricsCollector(redisURL, prefix string) (*MetricsCollector, error) {
	if redisURL == "" {
		return nil, fmt.Errorf("redis url required for metrics collection")
	}
	if prefix == "" {
		prefix = defaultMetricsPrefix
	}
	opts, err := redis.ParseURL(redisURL)
	if err != nil {
		opts = &redis.Options{Addr: redisURL}
	}
	client := redis.NewClient(opts)
	return &MetricsCollector{client: client, prefix: prefix}, nil
}

// Close shuts down the underlying Redis client.
func (mc *MetricsCollector) Close() error {
	if mc == nil || mc.client == nil {
		return nil
	}
	return mc.client.Close()
}

// Collect fetches the latest relay metrics snapshot.
func (mc *MetricsCollector) Collect(ctx context.Context) (*RelayMetrics, error) {
	if mc == nil || mc.client == nil {
		return nil, fmt.Errorf("metrics collector not initialized")
	}
	report := &RelayMetrics{
		Generated:          time.Now(),
		DirectOutcomeCount: make(map[string]int),
		CandidateCount:     make(map[string]int),
		ErrorCount:         make(map[string]int),
	}
	pingStarted := time.Now()
	if err := mc.client.Ping(ctx).Err(); err != nil {
		return nil, fmt.Errorf("redis health: %w", err)
	}
	report.RedisLatency = time.Since(pingStarted)
	control, err := mc.collectControl(ctx)
	if err != nil {
		return nil, err
	}
	report.Control = control
	services, err := mc.collectServices(ctx, report.Generated)
	if err != nil {
		return nil, err
	}
	report.Services = services
	var totalDuration time.Duration
	pattern := fmt.Sprintf("%s:%s:sessions:*", mc.prefix, mailboxStoreVersion)
	var cursor uint64
	for {
		keys, nextCursor, err := mc.client.Scan(ctx, cursor, pattern, 200).Result()
		if err != nil {
			return nil, err
		}
		cursor = nextCursor
		if len(keys) > 0 {
			values, err := mc.client.MGet(ctx, keys...).Result()
			if err != nil {
				return nil, err
			}
			ttls, err := mc.sessionTTLs(ctx, keys)
			if err != nil {
				return nil, err
			}
			for i, raw := range values {
				if raw == nil {
					continue
				}
				data, err := bytesFromInterface(raw)
				if err != nil {
					continue
				}
				var sess rendezvousSession
				if err := json.Unmarshal(data, &sess); err != nil {
					continue
				}
				if !validMailboxSessionID(sess.Code) {
					continue
				}
				report.TotalSessions++
				snap := snapshotFromSession(&sess, report.Generated)
				if ttls[i] > 0 {
					snap.TTLRemaining = ttls[i]
					snap.ExpiresAt = report.Generated.Add(ttls[i])
				}
				if sess.Stats == nil {
					report.ActiveSessions++
					if snap.HasSender && !snap.HasReceiver {
						report.WaitingForReceiver++
					}
					if snap.HasReceiver && !snap.HasSender {
						report.WaitingForSender++
					}
					report.Active = append(report.Active, snap)
				} else {
					candidate := normalizeMetricsLabel(sess.Stats.Candidate, "unknown")
					report.CandidateCount[candidate]++
					outcome := normalizeMetricsLabel(sess.Stats.DirectOutcome, "unknown")
					report.DirectOutcomeCount[outcome]++

					if sess.Stats.Completed {
						report.CompletedSessions++
						if strings.EqualFold(sess.Stats.Transport, "relay") {
							report.RelayTransfers++
						} else {
							report.P2PTransfers++
						}
						report.TotalBytes = saturatingMetricsAdd(report.TotalBytes, sess.Stats.Bytes)
						totalDuration = time.Duration(saturatingMetricsAdd(
							int64(totalDuration),
							int64(metricsDurationFromMillis(sess.Stats.DurationMillis)),
						))
					} else {
						report.FailedSessions++
						errKey := normalizeMetricsError(sess.Stats.Error)
						report.ErrorCount[errKey]++
						report.RecentFailures = append(report.RecentFailures, snap)
					}
					report.Recent = append(report.Recent, snap)
				}
			}
		}
		if cursor == 0 {
			break
		}
	}
	sort.Slice(report.Active, func(i, j int) bool {
		return report.Active[i].CreatedAt.After(report.Active[j].CreatedAt)
	})
	if len(report.Active) > maxActiveSessions {
		report.Active = report.Active[:maxActiveSessions]
	}
	sort.Slice(report.Recent, func(i, j int) bool {
		return report.Recent[i].UpdatedAt.After(report.Recent[j].UpdatedAt)
	})
	if len(report.Recent) > maxRecentSessions {
		report.Recent = report.Recent[:maxRecentSessions]
	}
	sort.Slice(report.RecentFailures, func(i, j int) bool {
		return report.RecentFailures[i].UpdatedAt.After(report.RecentFailures[j].UpdatedAt)
	})
	if len(report.RecentFailures) > maxRecentFailures {
		report.RecentFailures = report.RecentFailures[:maxRecentFailures]
	}
	if report.CompletedSessions > 0 {
		report.AvgDuration = totalDuration / time.Duration(report.CompletedSessions)
		if report.AvgDuration > 0 {
			avgBytes := float64(report.TotalBytes) / float64(report.CompletedSessions)
			report.AvgThroughputMBps = (avgBytes / report.AvgDuration.Seconds()) / (1024 * 1024)
		}
	}
	return report, nil
}

// saturatingMetricsAdd prevents corrupted or legacy counters from wrapping dashboard totals.
func saturatingMetricsAdd(total, value int64) int64 {
	if value <= 0 {
		return total
	}
	if total > math.MaxInt64-value {
		return math.MaxInt64
	}
	return total + value
}

// metricsDurationFromMillis converts untrusted persisted data without integer wraparound.
func metricsDurationFromMillis(milliseconds int64) time.Duration {
	if milliseconds <= 0 {
		return 0
	}
	if milliseconds > math.MaxInt64/int64(time.Millisecond) {
		return time.Duration(math.MaxInt64)
	}
	return time.Duration(milliseconds) * time.Millisecond
}

// controlKey is the Redis key holding operator controls.
func (mc *MetricsCollector) controlKey() string {
	return operatorControlKey(mc.prefix)
}

// serviceKey is the Redis key a service named name publishes its heartbeat
// to; it must match ServiceTelemetry.serviceKey.
func (mc *MetricsCollector) serviceKey(name string) string {
	return fmt.Sprintf("%s:ops:services:%s", mc.prefix, name)
}

// collectControl reads the current operator controls for display.
func (mc *MetricsCollector) collectControl(ctx context.Context) (OperatorControl, error) {
	record, err := readOperatorControl(ctx, mc.client, mc.prefix)
	if err != nil {
		return OperatorControl{}, err
	}
	control := OperatorControl{Draining: record.Draining, UpdatedBy: record.UpdatedBy}
	if record.UpdatedUnix > 0 {
		control.UpdatedAt = time.Unix(record.UpdatedUnix, 0)
	}
	return control, nil
}

// collectServices reads the mailbox and relay heartbeats in one MGET. A
// missing heartbeat still yields a named, offline snapshot so the dashboard
// always shows both services.
func (mc *MetricsCollector) collectServices(ctx context.Context, now time.Time) ([]ServiceSnapshot, error) {
	names := []string{"mailbox", "relay"}
	keys := make([]string, 0, len(names))
	for _, name := range names {
		keys = append(keys, mc.serviceKey(name))
	}
	values, err := mc.client.MGet(ctx, keys...).Result()
	if err != nil {
		return nil, fmt.Errorf("read service telemetry: %w", err)
	}
	services := make([]ServiceSnapshot, 0, len(names))
	for i, name := range names {
		snap := ServiceSnapshot{Name: name}
		if values[i] == nil {
			services = append(services, snap)
			continue
		}
		data, err := bytesFromInterface(values[i])
		if err != nil {
			return nil, fmt.Errorf("decode %s telemetry: %w", name, err)
		}
		var record serviceTelemetryRecord
		if err := json.Unmarshal(data, &record); err != nil {
			return nil, fmt.Errorf("decode %s telemetry: %w", name, err)
		}
		snap = serviceSnapshotFromRecord(record, now)
		services = append(services, snap)
	}
	return services, nil
}

// serviceSnapshotFromRecord converts a heartbeat for display. A service is
// online only if its last update is within serviceHeartbeatTTL.
func serviceSnapshotFromRecord(record serviceTelemetryRecord, now time.Time) ServiceSnapshot {
	started := time.Unix(record.StartedUnix, 0)
	updated := time.Unix(record.UpdatedUnix, 0)
	uptime := now.Sub(started)
	if uptime < 0 {
		uptime = 0
	}
	return ServiceSnapshot{
		Name:              record.Name,
		Online:            !updated.IsZero() && now.Sub(updated) <= serviceHeartbeatTTL,
		Draining:          record.Draining,
		StartedAt:         started,
		UpdatedAt:         updated,
		Uptime:            uptime,
		Requests:          record.Requests,
		RequestErrors:     record.RequestErrors,
		ActiveRequests:    record.ActiveRequests,
		Connections:       record.Connections,
		ActiveConnections: record.ActiveConnections,
		WaitingPeers:      record.WaitingPeers,
		ActivePairs:       record.ActivePairs,
		CompletedPairs:    record.CompletedPairs,
		BytesRelayed:      record.BytesRelayed,
		Errors:            record.Errors,
		LastError:         record.LastError,
	}
}

// sessionTTLs fetches the remaining Redis TTL of each key in one pipeline.
func (mc *MetricsCollector) sessionTTLs(ctx context.Context, keys []string) ([]time.Duration, error) {
	pipe := mc.client.Pipeline()
	cmds := make([]*redis.DurationCmd, 0, len(keys))
	for _, key := range keys {
		cmds = append(cmds, pipe.PTTL(ctx, key))
	}
	if _, err := pipe.Exec(ctx); err != nil && err != redis.Nil {
		return nil, fmt.Errorf("read session TTLs: %w", err)
	}
	ttls := make([]time.Duration, len(cmds))
	for i, cmd := range cmds {
		ttls[i] = cmd.Val()
	}
	return ttls, nil
}

// SetDraining enables or disables acceptance of new sessions. Redis access is
// the authorization boundary for this operator action.
func (mc *MetricsCollector) SetDraining(ctx context.Context, draining bool) error {
	record := operatorControlRecord{
		Draining:    draining,
		UpdatedUnix: time.Now().Unix(),
		UpdatedBy:   "dashboard",
	}
	payload, err := json.Marshal(record)
	if err != nil {
		return fmt.Errorf("marshal operator control: %w", err)
	}
	if err := mc.client.Set(ctx, mc.controlKey(), payload, 0).Err(); err != nil {
		return fmt.Errorf("set drain state: %w", err)
	}
	return nil
}

// TerminateSession removes one rendezvous session. It cannot terminate an
// already-established direct P2P connection, which no longer traverses Redis.
func (mc *MetricsCollector) TerminateSession(ctx context.Context, sessionID string) error {
	sessionID = strings.TrimSpace(sessionID)
	if !validMailboxSessionID(sessionID) {
		return fmt.Errorf("invalid session identifier")
	}
	key := fmt.Sprintf("%s:%s:sessions:%s", mc.prefix, mailboxStoreVersion, sessionID)
	activeKey := fmt.Sprintf("%s:%s:active-sessions", mc.prefix, mailboxStoreVersion)
	var deleteCommand *redis.IntCmd
	_, err := mc.client.TxPipelined(ctx, func(pipe redis.Pipeliner) error {
		deleteCommand = pipe.Del(ctx, key)
		pipe.ZRem(ctx, activeKey, sessionID)
		return nil
	})
	if err != nil {
		return fmt.Errorf("terminate session: %w", err)
	}
	deleted := deleteCommand.Val()
	if deleted == 0 {
		return fmt.Errorf("terminate session: %w", errSessionNotFound)
	}
	return nil
}

// normalizeMetricsLabel lowercases and trims a label for aggregation,
// substituting fallback when it is empty.
func normalizeMetricsLabel(v, fallback string) string {
	v = strings.TrimSpace(strings.ToLower(v))
	if v == "" {
		return fallback
	}
	return v
}

// normalizeMetricsError folds a free-form error into a short bucket for the
// failure breakdown. Known cases get fixed names; otherwise the text before
// the first ':' is kept (dropping wrapped detail such as addresses) and
// capped at 64 bytes.
func normalizeMetricsError(errMsg string) string {
	msg := strings.TrimSpace(strings.ToLower(errMsg))
	if msg == "" {
		return "unknown"
	}
	switch {
	case strings.Contains(msg, "deadline exceeded"):
		return "deadline exceeded"
	case strings.Contains(msg, "timeout"):
		return "timeout"
	case strings.Contains(msg, "noise"):
		return "noise error"
	case strings.Contains(msg, "relay"):
		return "relay error"
	case strings.Contains(msg, "no usable transport candidates"):
		return "no candidates"
	}
	if idx := strings.Index(msg, ":"); idx > 0 {
		msg = msg[:idx]
	}
	if len(msg) > 64 {
		msg = msg[:64] + "..."
	}
	return msg
}

// snapshotFromSession converts a stored session for the dashboard. Reported
// stats decide the final state (p2p, relay, or failed); without them the
// state comes from which roles have registered.
func snapshotFromSession(sess *rendezvousSession, now time.Time) SessionSnapshot {
	var created time.Time
	if sess.CreatedUnix > 0 {
		created = time.Unix(sess.CreatedUnix, 0)
	} else {
		created = now
	}
	ttl := time.Duration(sess.TTLSeconds) * time.Second
	if ttl <= 0 {
		ttl = 10 * time.Minute
	}
	expires := created.Add(ttl)
	remaining := expires.Sub(now)
	if remaining < 0 {
		remaining = 0
	}
	snap := SessionSnapshot{
		ID:           sess.Code,
		Code:         sessionDisplayAlias(sess),
		CreatedAt:    created,
		ExpiresAt:    expires,
		TTLRemaining: remaining,
		HasSender:    sess.Sender != nil,
		HasReceiver:  sess.Receiver != nil,
	}
	snap.State = sessionStateFromPeers(snap.HasSender, snap.HasReceiver)
	if sess.Stats != nil {
		snap.Mode = sess.Stats.Mode
		snap.Transport = sess.Stats.Transport
		snap.Candidate = sess.Stats.Candidate
		snap.DirectOutcome = sess.Stats.DirectOutcome
		snap.DirectSummary = sess.Stats.DirectSummary
		snap.Bytes = sess.Stats.Bytes
		snap.Duration = time.Duration(sess.Stats.DurationMillis) * time.Millisecond
		snap.Completed = sess.Stats.Completed
		snap.Error = sess.Stats.Error
		if sess.Stats.UpdatedUnix > 0 {
			snap.UpdatedAt = time.Unix(sess.Stats.UpdatedUnix, 0)
		} else {
			snap.UpdatedAt = now
		}
		if sess.Stats.Completed {
			if strings.EqualFold(sess.Stats.Transport, "relay") {
				snap.State = "relay"
			} else {
				snap.State = "p2p"
			}
		} else {
			snap.State = "failed"
		}
	} else {
		snap.UpdatedAt = created
	}
	return snap
}

// sessionDisplayAlias combines the opaque session ID with the sender's random
// capability verifier to derive a session-specific operator label.
func sessionDisplayAlias(sess *rendezvousSession) string {
	if sess == nil || sess.Sender == nil {
		return "unknown"
	}
	return mailboxDiagnosticAlias(sess.Code, sess.Sender.CapabilityHash)
}

// sessionStateFromPeers names a session's progress before any stats exist.
func sessionStateFromPeers(hasSender, hasReceiver bool) string {
	switch {
	case hasSender && hasReceiver:
		return "negotiating"
	case hasSender:
		return "waiting receiver"
	case hasReceiver:
		return "waiting sender"
	default:
		return "unclaimed"
	}
}

// bytesFromInterface unwraps an MGET reply value, which go-redis may return
// as a string or []byte.
func bytesFromInterface(v interface{}) ([]byte, error) {
	switch val := v.(type) {
	case string:
		return []byte(val), nil
	case []byte:
		return val, nil
	default:
		return nil, fmt.Errorf("unsupported redis type %T", v)
	}
}
