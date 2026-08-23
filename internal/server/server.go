package server

import (
	"net/http"

	"github.com/hamza-m-masood/goidc/internal/config"
)

// Run serves until the listener fails.
//
// It returns the error rather than calling log.Fatal: os.Exit is main's
// decision to make, and returning keeps this package callable from a test.
func Run(cfg *config.Config) error {
	return http.ListenAndServe(cfg.Listen, newMux(cfg))
}

// newMux registers every route on its own ServeMux.
//
// Deliberately not http.DefaultServeMux: that is a package-level global, so it
// cannot be built twice for a test, and any package in the dependency graph can
// silently register routes on it (net/http/pprof does exactly that on import).
//
// cfg is unused today but every endpoint from M1 onwards needs it — the
// discovery document and JWKS are both derived from cfg.Issuer.
func newMux(cfg *config.Config) *http.ServeMux {
	mux := http.NewServeMux()
	mux.HandleFunc("/healthz", healthz)
	return mux
}

func healthz(resp http.ResponseWriter, req *http.Request) {
	resp.Write([]byte("ok\n"))
}
