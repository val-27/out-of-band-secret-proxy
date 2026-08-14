package main

import (
	"context"
	"flag"
	"log/slog"
	"os"
	"os/signal"
	"syscall"

	"github.com/arqbound/out-of-band-secret-proxy/internal/certs"
	"github.com/arqbound/out-of-band-secret-proxy/internal/config"
	"github.com/arqbound/out-of-band-secret-proxy/internal/proxy"
)

func main() {
	configPath := flag.String("config", "/etc/oob-proxy/config.json", "path to JSON config")
	flag.Parse()

	logger := slog.New(slog.NewJSONHandler(os.Stdout, &slog.HandlerOptions{Level: slog.LevelInfo}))
	slog.SetDefault(logger)

	cfg, err := config.Load(*configPath)
	if err != nil {
		logger.Error("load config", "err", err)
		os.Exit(1)
	}

	ca, err := certs.LoadOrGenerate(cfg.CACertFile, cfg.CAKeyFile)
	if err != nil {
		logger.Error("load/generate CA", "err", err)
		os.Exit(1)
	}
	if cfg.CACertFile != "" {
		logger.Info("MITM CA ready", "cert", cfg.CACertFile)
	}

	srv := proxy.New(cfg, ca, logger)

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	if err := srv.ListenAndServe(ctx); err != nil {
		logger.Error("proxy exited", "err", err)
		os.Exit(1)
	}
}
