package main

import (
	"flag"
	"log"

	"github.com/hamza-m-masood/goidc/internal/config"
	"github.com/hamza-m-masood/goidc/internal/server"
)

func main() {
	configPath := flag.String("config", "config.yaml", "path to the goidc configuration file")
	flag.Parse()

	cfg, err := config.Load(*configPath)
	if err != nil {
		log.Fatal(err)
	}

	log.Fatal(server.Run(cfg))
}
