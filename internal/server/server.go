package server

import (
	"log"
	"net/http"

	"github.com/hamza-m-masood/goidc/internal/config"
)

func Server(cfg *config.Config) {
	http.HandleFunc("/healthz", Healthz)
	log.Fatal(http.ListenAndServe(cfg.Listen, nil))
}

func Healthz(resp http.ResponseWriter, req *http.Request) {
	resp.Write([]byte("ok\n"))
}
