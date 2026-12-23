package main

import (
	"flag"
	"fmt"
	"log/slog"
	"os"
	"runtime"

	"github.com/hamza-m-masood/tinyid/internal/config"
	"github.com/hamza-m-masood/tinyid/internal/server"
)

// Overridden at link time via -ldflags "-X main.version=... -X main.commit=... -X main.buildDate=...".
var (
	version   = "dev"
	commit    = "none"
	buildDate = "unknown"
)

func main() {
	configPath := flag.String("config", "config.yaml", "path to the tinyid configuration file")
	showVersion := flag.Bool("version", false, "print version and build info and exit")
	flag.Parse()

	if *showVersion {
		fmt.Printf("tinyid %s (commit=%s, built=%s, go=%s)\n", version, commit, buildDate, runtime.Version())
		return
	}

	logger := slog.New(slog.NewJSONHandler(os.Stdout, nil))
	logger.Info("starting tinyid", "version", version, "commit", commit, "build_date", buildDate, "go", runtime.Version())

	cfg, err := config.Load(*configPath)
	if err != nil {
		logger.Error("failed to load config", "error", err)
		os.Exit(1)
	}

	if err := server.Run(cfg); err != nil {
		logger.Error("server exited with error", "error", err)
		os.Exit(1)
	}
}
