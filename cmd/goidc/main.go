package main

import (
	"flag"
	"log"

	"github.com/hamza-m-masood/goidc/internal/config"
	"github.com/hamza-m-masood/goidc/internal/server"
)

func main() {
	configPtr := flag.String("config", "config.yaml", "Config file to configure goidc")
	flag.Parse()
	cfg, err := config.Load(*configPtr)
	if err != nil {
		log.Fatal(err)
	}

	server.Server(cfg)
}
