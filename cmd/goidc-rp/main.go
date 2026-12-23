package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"log"
	"net/http"
	"net/url"
	"os"

	"github.com/hamza-m-masood/goidc/internal/rp"
)

func main() {
	issuer := flag.String("issuer", "http://localhost:8080", "OIDC issuer URL")
	clientID := flag.String("client-id", "orchestration", "client_id")
	clientSecret := flag.String("client-secret", "", "client_secret (leave empty for public clients)")
	redirectURI := flag.String("redirect-uri", "http://localhost:9090/callback", "registered redirect_uri")
	scope := flag.String("scope", "openid profile", "space-separated scopes")
	username := flag.String("username", "", "if set, run headless login flow with this username")
	password := flag.String("password", "", "password for headless login flow")
	flag.Parse()

	client := &rp.Client{
		Issuer:       *issuer,
		ClientID:     *clientID,
		ClientSecret: *clientSecret,
		RedirectURI:  *redirectURI,
		Scope:        *scope,
	}

	ctx := context.Background()
	if *username != "" {
		tokens, idClaims, uiClaims, err := client.HeadlessFlow(ctx, *username, *password)
		if err != nil {
			log.Fatal(err)
		}
		printResult(tokens, idClaims, uiClaims)
		return
	}

	disc, err := client.Discover(ctx)
	if err != nil {
		log.Fatalf("discovery failed: %v", err)
	}
	jwks, err := client.FetchJWKS(ctx, disc.JWKSURI)
	if err != nil {
		log.Fatalf("jwks failed: %v", err)
	}
	authURL, state, nonce, verifier, err := client.StartAuth(disc)
	if err != nil {
		log.Fatal(err)
	}

	u, err := url.Parse(*redirectURI)
	if err != nil {
		log.Fatal(err)
	}

	done := make(chan error, 1)
	mux := http.NewServeMux()
	mux.HandleFunc(u.Path, func(w http.ResponseWriter, r *http.Request) {
		if e := r.URL.Query().Get("error"); e != "" {
			http.Error(w, e+": "+r.URL.Query().Get("error_description"), http.StatusBadRequest)
			done <- fmt.Errorf("authorize error %s: %s", e, r.URL.Query().Get("error_description"))
			return
		}
		if r.URL.Query().Get("state") != state {
			http.Error(w, "state mismatch", http.StatusBadRequest)
			done <- fmt.Errorf("state mismatch")
			return
		}
		tokens, err := client.ExchangeCode(ctx, disc, r.URL.Query().Get("code"), verifier)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadGateway)
			done <- err
			return
		}
		idClaims, err := client.VerifyIDToken(jwks, tokens.IDToken, nonce)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadGateway)
			done <- err
			return
		}
		uiClaims, err := client.Userinfo(ctx, disc, tokens.AccessToken)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadGateway)
			done <- err
			return
		}
		printResult(tokens, idClaims, uiClaims)
		_, _ = fmt.Fprintln(w, "OIDC login verified! Check terminal output.")
		done <- nil
	})

	fmt.Printf("Discovery OK (%s)\nOpen in your browser:\n  %s\n", disc.Issuer, authURL)
	srv := &http.Server{Addr: u.Host, Handler: mux}
	go func() {
		if err := srv.ListenAndServe(); err != nil && err != http.ErrServerClosed {
			done <- err
		}
	}()
	if err := <-done; err != nil {
		log.Fatal(err)
	}
	_ = srv.Close()
}

func printResult(tokens *rp.TokenSet, idClaims, uiClaims map[string]any) {
	enc := json.NewEncoder(os.Stdout)
	enc.SetIndent("", "  ")
	_ = enc.Encode(map[string]any{
		"scope":             tokens.Scope,
		"expires_in":        tokens.ExpiresIn,
		"has_refresh_token": tokens.RefreshToken != "",
		"id_token_claims":   idClaims,
		"userinfo_claims":   uiClaims,
	})
}
