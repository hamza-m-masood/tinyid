package rp

import (
	"context"
	"net/http/httptest"
	"path/filepath"
	"testing"
	"time"

	"github.com/hamza-m-masood/goidc/internal/config"
	"github.com/hamza-m-masood/goidc/internal/server"
)

func TestEndToEndConfidentialAndPublicClientsWithSQLite(t *testing.T) {
	dir := t.TempDir()

	// Start a real httptest server first so we know its exact canonical URL.
	var handlerSrv *server.Server
	ts := httptest.NewUnstartedServer(nil)
	ts.Start()
	defer ts.Close()

	cfg := &config.Config{
		Issuer:         ts.URL,
		Listen:         "127.0.0.1:0",
		SigningKey:     filepath.Join(dir, "key.pem"),
		AccessTokenTTL: 15 * time.Minute,
		IDTokenTTL:     15 * time.Minute,
		CodeTTL:        time.Minute,
		Storage:        config.StorageConfig{Driver: "sqlite", DSN: filepath.Join(dir, "goidc.db")},
		Clients: []config.Client{
			{
				ID:           "orchestration",
				SecretFile:   "dummy",
				Secret:       "orch-secret",
				Audience:     "orchestration",
				RedirectURIs: []string{"http://localhost:9090/callback"},
				GrantTypes:   []string{config.GrantAuthorizationCode, config.GrantRefreshToken},
				Scopes:       []string{"openid", "profile", "email", "offline_access"},
			},
			{
				ID:           "console",
				Audience:     "console",
				RedirectURIs: []string{"http://localhost:9091/"},
				GrantTypes:   []string{config.GrantAuthorizationCode},
				Scopes:       []string{"openid", "profile", "email"},
			},
		},
		Users: []config.User{{
			Sub:               "8f14e45f-ea6b-4a2f-9c1d-3b7c2e5a1d90",
			PreferredUsername: "admin",
			Email:             "admin@example.com",
			Name:              "Admin User",
			PasswordHash:      "$2a$10$xT.lgf0egiBpaBOMQEhvp.83ZmFeu5lw0jj36k5Zeec841tUyvGEW",
		}},
	}

	var err error
	handlerSrv, err = server.New(cfg)
	if err != nil {
		t.Fatalf("server.New: %v", err)
	}
	defer handlerSrv.Close()
	ts.Config.Handler = handlerSrv.Handler()

	ctx := context.Background()

	// 1. Confidential client full flow + refresh token rotation.
	conf := &Client{
		Issuer:       ts.URL,
		ClientID:     "orchestration",
		ClientSecret: "orch-secret",
		RedirectURI:  "http://localhost:9090/callback",
		Scope:        "openid profile email offline_access",
		HTTPClient:   ts.Client(),
	}
	tokens, idClaims, uiClaims, err := conf.HeadlessFlow(ctx, "admin", "password")
	if err != nil {
		t.Fatalf("confidential HeadlessFlow: %v", err)
	}
	if idClaims["sub"] != "8f14e45f-ea6b-4a2f-9c1d-3b7c2e5a1d90" || uiClaims["email"] != "admin@example.com" {
		t.Errorf("unexpected claims: id=%+v ui=%+v", idClaims, uiClaims)
	}
	disc, _ := conf.Discover(ctx)
	jwks, _ := conf.FetchJWKS(ctx, disc.JWKSURI)
	refreshed, err := conf.Refresh(ctx, disc, tokens.RefreshToken)
	if err != nil {
		t.Fatalf("Refresh: %v", err)
	}
	if _, err := conf.VerifyIDToken(jwks, refreshed.IDToken, ""); err != nil {
		t.Fatalf("VerifyIDToken(refreshed): %v", err)
	}

	// 2. Public client full flow (no secret, mandatory PKCE).
	pub := &Client{
		Issuer:      ts.URL,
		ClientID:    "console",
		RedirectURI: "http://localhost:9091/",
		Scope:       "openid profile email",
		HTTPClient:  ts.Client(),
	}
	_, pubID, pubUI, err := pub.HeadlessFlow(ctx, "admin", "password")
	if err != nil {
		t.Fatalf("public HeadlessFlow: %v", err)
	}
	if pubID["aud"] != "console" || pubUI["preferred_username"] != "admin" {
		t.Errorf("unexpected public client claims: id=%+v ui=%+v", pubID, pubUI)
	}
}
