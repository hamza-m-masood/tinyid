package server

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/hamza-m-masood/goidc/internal/config"
	"github.com/hamza-m-masood/goidc/internal/keys"
	"github.com/hamza-m-masood/goidc/internal/storage"
)

// Server wires all OIDC endpoints, storage, keys, and middleware.
type Server struct {
	cfg         *config.Config
	keys        *keys.KeySet
	store       storage.Store
	clients     storage.ClientStore
	users       storage.UserStore
	limiter     *loginLimiter
	corsOrigins map[string]bool
	corsAll     bool
	logger      *slog.Logger
	mux         *http.ServeMux
	handler     http.Handler
}

// New constructs a fully initialized OIDC Server from cfg.
func New(cfg *config.Config) (*Server, error) {
	signingPath := cfg.ResolvePath(cfg.SigningKey)
	verifyPaths := make([]string, len(cfg.VerificationKeys))
	for i, p := range cfg.VerificationKeys {
		verifyPaths[i] = cfg.ResolvePath(p)
	}

	ks, err := keys.Load(signingPath, verifyPaths)
	if err != nil {
		return nil, err
	}
	store, err := storage.Open(cfg)
	if err != nil {
		return nil, err
	}

	s := &Server{
		cfg:         cfg,
		keys:        ks,
		store:       store,
		clients:     storage.NewStaticClients(cfg.Clients),
		users:       storage.NewStaticUsers(cfg.Users),
		limiter:     newLoginLimiter(cfg.LoginRateLimit),
		corsOrigins: map[string]bool{},
		logger:      slog.New(slog.NewJSONHandler(os.Stdout, nil)),
	}
	s.initCORS()
	s.mux = s.buildMux()
	s.handler = s.withLogging(s.withCORS(s.mux))
	return s, nil
}

func (s *Server) initCORS() {
	if len(s.cfg.CORSAllowedOrigins) > 0 {
		for _, o := range s.cfg.CORSAllowedOrigins {
			if o == "*" {
				s.corsAll = true
			} else {
				s.corsOrigins[strings.TrimRight(o, "/")] = true
			}
		}
		return
	}
	// Default: allow origins of every registered client redirect URI so public
	// browser clients (Console, Web Modeler UI) work without extra config.
	for _, c := range s.cfg.Clients {
		for _, raw := range c.RedirectURIs {
			if u, err := url.Parse(raw); err == nil && u.Scheme != "" && u.Host != "" {
				s.corsOrigins[u.Scheme+"://"+u.Host] = true
			}
		}
	}
}

func (s *Server) buildMux() *http.ServeMux {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", healthz)
	mux.HandleFunc("GET /readyz", s.handleReadyz)
	mux.HandleFunc("GET /.well-known/openid-configuration", s.handleDiscovery)
	mux.HandleFunc("GET /.well-known/jwks.json", s.handleJWKS)
	mux.HandleFunc("GET /login", s.handleLoginGet)
	mux.HandleFunc("POST /login", s.handleLoginPost)
	mux.HandleFunc("GET /logout", s.handleLogout)
	mux.HandleFunc("POST /logout", s.handleLogout)
	mux.HandleFunc("GET /authorize", s.handleAuthorize)
	mux.HandleFunc("POST /authorize", s.handleAuthorize)
	mux.HandleFunc("POST /token", s.handleToken)
	mux.HandleFunc("GET /userinfo", s.handleUserinfo)
	mux.HandleFunc("POST /userinfo", s.handleUserinfo)
	mux.HandleFunc("POST /revoke", s.handleRevoke)
	mux.HandleFunc("POST /introspect", s.handleIntrospect)
	return mux
}

func (s *Server) Handler() http.Handler { return s.handler }
func (s *Server) Close() error          { return s.store.Close() }

// Run starts the HTTP server and shuts down gracefully on SIGINT/SIGTERM.
func Run(cfg *config.Config) error {
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	return RunContext(ctx, cfg)
}

// RunContext serves until ctx is cancelled or the listener fails.
func RunContext(ctx context.Context, cfg *config.Config) error {
	s, err := New(cfg)
	if err != nil {
		return err
	}
	defer s.Close()

	ln, err := net.Listen("tcp", cfg.Listen)
	if err != nil {
		return err
	}

	httpSrv := &http.Server{
		Handler:           s.Handler(),
		ReadHeaderTimeout: 10 * time.Second,
	}

	s.logger.Info("goidc listening", "addr", ln.Addr().String(), "issuer", cfg.Issuer, "kid", s.keys.ActiveKID())

	errCh := make(chan error, 1)
	go func() {
		if err := httpSrv.Serve(ln); err != nil && !errors.Is(err, http.ErrServerClosed) {
			errCh <- err
		}
		close(errCh)
	}()

	select {
	case err := <-errCh:
		return err
	case <-ctx.Done():
		s.logger.Info("shutting down gracefully")
		shutCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		return httpSrv.Shutdown(shutCtx)
	}
}

// newMux keeps minimal standalone route construction for tests.
func newMux(cfg *config.Config) *http.ServeMux {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", healthz)
	return mux
}

func healthz(w http.ResponseWriter, _ *http.Request) {
	_, _ = w.Write([]byte("ok\n"))
}

// CORS applies to browser-callable OIDC endpoints (M7).
func isCORSPath(p string) bool {
	switch p {
	case "/token", "/.well-known/jwks.json", "/.well-known/openid-configuration", "/userinfo", "/revoke":
		return true
	}
	return false
}

func (s *Server) withCORS(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if isCORSPath(r.URL.Path) {
			origin := r.Header.Get("Origin")
			if origin != "" {
				w.Header().Add("Vary", "Origin")
				if s.corsAll {
					w.Header().Set("Access-Control-Allow-Origin", "*")
				} else if s.corsOrigins[origin] {
					w.Header().Set("Access-Control-Allow-Origin", origin)
				}
				if w.Header().Get("Access-Control-Allow-Origin") != "" {
					w.Header().Set("Access-Control-Allow-Methods", "GET, POST, OPTIONS")
					w.Header().Set("Access-Control-Allow-Headers", "Authorization, Content-Type")
				}
			}
			if r.Method == http.MethodOptions {
				w.WriteHeader(http.StatusNoContent)
				return
			}
		}
		next.ServeHTTP(w, r)
	})
}

type reqMetaKey struct{}

type reqMeta struct {
	clientID string
}

func setClientID(r *http.Request, id string) {
	if m, ok := r.Context().Value(reqMetaKey{}).(*reqMeta); ok && id != "" {
		m.clientID = id
	}
}

type statusWriter struct {
	http.ResponseWriter
	status int
}

func (w *statusWriter) WriteHeader(code int) {
	w.status = code
	w.ResponseWriter.WriteHeader(code)
}

func (s *Server) withLogging(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		start := time.Now()
		meta := &reqMeta{}
		sw := &statusWriter{ResponseWriter: w, status: http.StatusOK}
		next.ServeHTTP(sw, r.WithContext(context.WithValue(r.Context(), reqMetaKey{}, meta)))

		attrs := []any{
			"method", r.Method,
			"path", r.URL.Path,
			"status", sw.status,
			"duration_ms", time.Since(start).Milliseconds(),
		}
		if meta.clientID != "" {
			attrs = append(attrs, "client_id", meta.clientID)
		}
		s.logger.Info("http_request", attrs...)
	})
}

func (s *Server) audit(level slog.Level, r *http.Request, event, outcome, clientID, subject, reason string) {
	attrs := []any{
		"audit", true,
		"event", event,
		"outcome", outcome,
		"remote_ip", clientIP(r),
	}
	if clientID != "" {
		attrs = append(attrs, "client_id", clientID)
	}
	if subject != "" {
		attrs = append(attrs, "subject", subject)
	}
	if reason != "" {
		attrs = append(attrs, "reason", reason)
	}
	s.logger.Log(r.Context(), level, "audit_event", attrs...)
}

func clientIP(r *http.Request) string {
	if xff := r.Header.Get("X-Forwarded-For"); xff != "" {
		if ip, _, _ := strings.Cut(xff, ","); strings.TrimSpace(ip) != "" {
			return strings.TrimSpace(ip)
		}
	}
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return r.RemoteAddr
	}
	return host
}

func randomToken(n int) (string, error) {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		return "", fmt.Errorf("crypto/rand: %w", err)
	}
	return base64.RawURLEncoding.EncodeToString(b), nil
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func writeOAuthError(w http.ResponseWriter, status int, code, desc string) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Pragma", "no-cache")
	body := map[string]string{"error": code}
	if desc != "" {
		body["error_description"] = desc
	}
	writeJSON(w, status, body)
}
