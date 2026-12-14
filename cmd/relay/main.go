// Command relay runs the Wormzy QUIC relay, the last-resort path when two
// peers cannot connect directly. It pairs clients by PAKE-derived session ID
// and forwards their already-encrypted streams. Redis is optional and only
// used to publish operator telemetry.
package main

import (
	"context"
	"flag"
	"fmt"
	"log"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/jdefrancesco/wormzy/internal/buildinfo"
	"github.com/jdefrancesco/wormzy/internal/transport"
)

// main runs the relay until SIGINT or SIGTERM. Telemetry may be nil; its
// methods are nil-safe, so the relay runs the same with or without Redis.
func main() {
	listen := flag.String("listen", ":3478", "UDP listen address for the QUIC relay")
	redisURL := flag.String("redis", defaultTelemetryRedisURL(), "redis URL for operator telemetry and controls")
	prefix := flag.String("prefix", "wormzy", "redis key prefix")
	pairIdle := flag.Duration("pair-idle", 5*time.Minute, "maximum paired time without relayed application data")
	pairLifetime := flag.Duration("pair-lifetime", 12*time.Hour, "absolute maximum lifetime of one relay pair")
	showVersion := flag.Bool("version", false, "print version and exit")
	flag.Parse()
	if *showVersion {
		fmt.Println(buildinfo.Current().Format("relay"))
		return
	}

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	telemetry, err := transport.NewServiceTelemetry(*redisURL, *prefix, "relay")
	if err != nil {
		log.Fatalf("relay telemetry: %v", err)
	}
	if telemetry == nil {
		log.Printf("relay telemetry disabled: configure -redis or WORMZY_RELAY_REDIS")
	} else {
		defer telemetry.Close()
	}
	opsDone := make(chan struct{})
	go func() {
		defer close(opsDone)
		telemetry.Run(ctx, 5*time.Second)
	}()

	server := &transport.RelayServer{
		Addr:            *listen,
		Telemetry:       telemetry,
		PairIdleTimeout: *pairIdle,
		PairLifetime:    *pairLifetime,
	}
	err = server.ListenAndServe(ctx)
	stopping := ctx.Err() != nil
	stop()
	<-opsDone
	if err != nil && !stopping {
		log.Fatalf("relay server error: %v", err)
	}
}

// defaultTelemetryRedisURL returns the first set of WORMZY_RELAY_REDIS,
// WORMZY_METRICS_REDIS, or WORMZY_MAILBOX_REDIS, or "" to disable telemetry.
func defaultTelemetryRedisURL() string {
	for _, name := range []string{"WORMZY_RELAY_REDIS", "WORMZY_METRICS_REDIS", "WORMZY_MAILBOX_REDIS"} {
		if value := os.Getenv(name); value != "" {
			return value
		}
	}
	return ""
}
