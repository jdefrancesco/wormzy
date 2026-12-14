// Package main provides the rendezvous server entrypoint for wormzy.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"os"
	"os/signal"
	"syscall"

	"github.com/jdefrancesco/wormzy/internal/buildinfo"
	"github.com/jdefrancesco/wormzy/internal/rendezvous"
)

// main runs the legacy TCP rendezvous server until interrupted. Without
// -tlscert and -tlskey it listens in plaintext.
func main() {
	addr := flag.String("addr", ":9999", "listen address")
	tlsCert := flag.String("tlscert", "", "TLS certificate file (PEM)")
	tlsKey := flag.String("tlskey", "", "TLS private key file (PEM)")
	showVersion := flag.Bool("version", false, "print version and exit")
	flag.Parse()
	if *showVersion {
		fmt.Println(buildinfo.Current().Format("rendezvous"))
		return
	}

	logger := slog.New(slog.NewTextHandler(os.Stdout, &slog.HandlerOptions{Level: slog.LevelInfo}))
	srv := &rendezvous.Server{
		Addr:        *addr,
		TLSCertFile: *tlsCert,
		TLSKeyFile:  *tlsKey,
		Logger:      logger,
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	if err := srv.ListenAndServe(ctx); err != nil && !errors.Is(err, context.Canceled) {
		logger.Error("rendezvous server stopped", "err", err)
		os.Exit(1)
	}

	logger.Info("rendezvous server stopped")
}
