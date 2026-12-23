package server

import (
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/hamza-m-masood/tinyid/internal/config"
	"github.com/hamza-m-masood/tinyid/internal/storage"
)

var errInvalidScope = errors.New("requested scope exceeds grant")

type tokenResponse struct {
	AccessToken  string `json:"access_token"`
	TokenType    string `json:"token_type"`
	ExpiresIn    int64  `json:"expires_in"`
	IDToken      string `json:"id_token,omitempty"`
	RefreshToken string `json:"refresh_token,omitempty"`
	Scope        string `json:"scope,omitempty"`
}

func (s *Server) handleToken(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Pragma", "no-cache")

	if err := r.ParseForm(); err != nil {
		writeOAuthError(w, http.StatusBadRequest, "invalid_request", "malformed form body")
		return
	}

	client, ok := s.authenticateClient(w, r, true)
	if !ok {
		return
	}

	switch grant := r.PostFormValue("grant_type"); grant {
	case config.GrantAuthorizationCode:
		s.handleAuthCodeGrant(w, r, client)
	case config.GrantRefreshToken:
		s.handleRefreshTokenGrant(w, r, client)
	case config.GrantClientCredentials:
		s.handleClientCredentialsGrant(w, r, client)
	default:
		s.audit(slog.LevelWarn, r, "token_error", "denied", client.ID, "", "unsupported_grant_type: "+grant)
		writeOAuthError(w, http.StatusBadRequest, "unsupported_grant_type", "unsupported grant_type")
	}
}

// authenticateClient supports client_secret_basic, client_secret_post, and none (for public clients).
func (s *Server) authenticateClient(w http.ResponseWriter, r *http.Request, allowPublic bool) (config.Client, bool) {
	basicID, basicSecret, hasBasic := r.BasicAuth()
	formID := r.PostFormValue("client_id")
	formSecret := r.PostFormValue("client_secret")

	if hasBasic && formSecret != "" {
		writeOAuthError(w, http.StatusBadRequest, "invalid_request", "multiple client authentication methods used")
		return config.Client{}, false
	}

	var id, secret string
	if hasBasic {
		// RFC 6749 §2.3.1: HTTP Basic client credentials are form-urlencoded.
		id = unescapeOrRaw(basicID)
		secret = unescapeOrRaw(basicSecret)
	} else {
		id = formID
		secret = formSecret
	}
	setClientID(r, id)

	client, found := s.clients.GetClient(id)
	if !found {
		s.failClientAuth(w, r, id, hasBasic)
		return config.Client{}, false
	}

	if client.IsPublic() {
		if !allowPublic || hasBasic || secret != "" {
			s.failClientAuth(w, r, id, hasBasic)
			return config.Client{}, false
		}
		return client, true
	}

	if secret == "" || subtle.ConstantTimeCompare([]byte(secret), []byte(client.Secret)) != 1 {
		s.failClientAuth(w, r, id, hasBasic)
		return config.Client{}, false
	}
	return client, true
}

func (s *Server) failClientAuth(w http.ResponseWriter, r *http.Request, clientID string, hadBasic bool) {
	s.audit(slog.LevelWarn, r, "token_error", "denied", clientID, "", "invalid_client")
	if hadBasic {
		w.Header().Set("WWW-Authenticate", `Basic realm="tinyid"`)
	}
	writeOAuthError(w, http.StatusUnauthorized, "invalid_client", "client authentication failed")
}

func unescapeOrRaw(s string) string {
	if u, err := url.QueryUnescape(s); err == nil {
		return u
	}
	return s
}

func (s *Server) handleAuthCodeGrant(w http.ResponseWriter, r *http.Request, client config.Client) {
	if !slices.Contains(client.GrantTypes, config.GrantAuthorizationCode) {
		writeOAuthError(w, http.StatusBadRequest, "unauthorized_client", "client not authorized for authorization_code")
		return
	}

	code := r.PostFormValue("code")
	redirectURI := r.PostFormValue("redirect_uri")
	verifier := r.PostFormValue("code_verifier")
	if code == "" || redirectURI == "" {
		writeOAuthError(w, http.StatusBadRequest, "invalid_request", "code and redirect_uri are required")
		return
	}

	ac, err := s.store.ConsumeAuthCode(r.Context(), code)
	if err != nil {
		s.audit(slog.LevelWarn, r, "token_error", "denied", client.ID, "", "auth code: "+err.Error())
		writeOAuthError(w, http.StatusBadRequest, "invalid_grant", "invalid, expired, or already-used authorization code")
		return
	}
	if ac.ClientID != client.ID || ac.RedirectURI != redirectURI {
		s.audit(slog.LevelWarn, r, "token_error", "denied", client.ID, ac.Sub, "client_id or redirect_uri mismatch")
		writeOAuthError(w, http.StatusBadRequest, "invalid_grant", "code does not match client_id or redirect_uri")
		return
	}

	// PKCE S256 verification (RFC 7636 §4.6).
	if ac.CodeChallenge != "" {
		if verifier == "" || !verifyPKCES256(verifier, ac.CodeChallenge) {
			s.audit(slog.LevelWarn, r, "token_error", "denied", client.ID, ac.Sub, "pkce verification failed")
			writeOAuthError(w, http.StatusBadRequest, "invalid_grant", "invalid code_verifier")
			return
		}
	} else if verifier != "" {
		writeOAuthError(w, http.StatusBadRequest, "invalid_grant", "unexpected code_verifier")
		return
	}

	user, ok := s.users.GetUserBySub(ac.Sub)
	if !ok {
		writeOAuthError(w, http.StatusBadRequest, "invalid_grant", "user not found")
		return
	}

	aud, err := resolveAudience(client, requestedAudience(r))
	if err != nil {
		writeOAuthError(w, http.StatusBadRequest, "invalid_request", err.Error())
		return
	}

	resp, err := s.mintUserTokens(client, user, ac.Scope, aud, ac.Nonce, ac.AuthTime)
	if err != nil {
		writeOAuthError(w, http.StatusInternalServerError, "server_error", "failed to mint tokens")
		return
	}

	if hasScope(ac.Scope, "offline_access") && slices.Contains(client.GrantTypes, config.GrantRefreshToken) {
		rawRT, err1 := randomToken(32)
		familyID, err2 := randomToken(16)
		if err1 != nil || err2 != nil {
			writeOAuthError(w, http.StatusInternalServerError, "server_error", "failed to generate refresh token")
			return
		}
		if err := s.store.SaveRefreshToken(r.Context(), storage.RefreshToken{
			TokenHash: storage.HashToken(rawRT),
			FamilyID:  familyID,
			ClientID:  client.ID,
			Sub:       user.Sub,
			Scope:     ac.Scope,
			AuthTime:  ac.AuthTime,
			ExpiresAt: time.Now().UTC().Add(s.cfg.EffectiveRefreshTokenTTL()),
		}); err != nil {
			writeOAuthError(w, http.StatusInternalServerError, "server_error", "failed to store refresh token")
			return
		}
		resp.RefreshToken = rawRT
	}

	s.audit(slog.LevelInfo, r, "token_issued", "success", client.ID, user.Sub, "grant_type=authorization_code")
	writeJSON(w, http.StatusOK, resp)
}

func (s *Server) handleRefreshTokenGrant(w http.ResponseWriter, r *http.Request, client config.Client) {
	if !slices.Contains(client.GrantTypes, config.GrantRefreshToken) {
		writeOAuthError(w, http.StatusBadRequest, "unauthorized_client", "client not authorized for refresh_token")
		return
	}

	rawRT := r.PostFormValue("refresh_token")
	if rawRT == "" {
		writeOAuthError(w, http.StatusBadRequest, "invalid_request", "refresh_token is required")
		return
	}
	reqScope := strings.TrimSpace(r.PostFormValue("scope"))

	aud, err := resolveAudience(client, requestedAudience(r))
	if err != nil {
		writeOAuthError(w, http.StatusBadRequest, "invalid_request", err.Error())
		return
	}

	newRawRT, err := randomToken(32)
	if err != nil {
		writeOAuthError(w, http.StatusInternalServerError, "server_error", "failed to generate refresh token")
		return
	}

	next, err := s.store.RotateRefreshToken(
		r.Context(),
		storage.HashToken(rawRT),
		client.ID,
		storage.HashToken(newRawRT),
		time.Now().UTC().Add(s.cfg.EffectiveRefreshTokenTTL()),
		func(granted string) (string, error) {
			if reqScope == "" {
				return granted, nil
			}
			grantedList := strings.Fields(granted)
			requested := strings.Fields(reqScope)
			for _, sc := range requested {
				if !slices.Contains(grantedList, sc) {
					return "", errInvalidScope
				}
			}
			return strings.Join(requested, " "), nil
		},
	)
	if err != nil {
		switch {
		case errors.Is(err, storage.ErrRefreshReplay):
			// Loudly log replay detection and whole-family revocation (RFC 6749 §10.4).
			s.audit(slog.LevelWarn, r, "refresh_replay_detected", "denied", client.ID, next.Sub, "reused rotated refresh token; revoked family "+next.FamilyID)
			writeOAuthError(w, http.StatusBadRequest, "invalid_grant", "refresh token replay detected; token family revoked")
		case errors.Is(err, errInvalidScope):
			s.audit(slog.LevelWarn, r, "token_error", "denied", client.ID, "", "invalid_scope on refresh")
			writeOAuthError(w, http.StatusBadRequest, "invalid_scope", "requested scope exceeds original grant")
		default:
			s.audit(slog.LevelWarn, r, "token_error", "denied", client.ID, "", "refresh_token: "+err.Error())
			writeOAuthError(w, http.StatusBadRequest, "invalid_grant", "invalid, expired, or revoked refresh token")
		}
		return
	}

	user, ok := s.users.GetUserBySub(next.Sub)
	if !ok {
		writeOAuthError(w, http.StatusBadRequest, "invalid_grant", "user not found")
		return
	}

	resp, err := s.mintUserTokens(client, user, next.Scope, aud, "", next.AuthTime)
	if err != nil {
		writeOAuthError(w, http.StatusInternalServerError, "server_error", "failed to mint tokens")
		return
	}
	resp.RefreshToken = newRawRT

	s.audit(slog.LevelInfo, r, "token_issued", "success", client.ID, user.Sub, "grant_type=refresh_token")
	writeJSON(w, http.StatusOK, resp)
}

func (s *Server) handleClientCredentialsGrant(w http.ResponseWriter, r *http.Request, client config.Client) {
	if client.IsPublic() || !slices.Contains(client.GrantTypes, config.GrantClientCredentials) {
		writeOAuthError(w, http.StatusBadRequest, "unauthorized_client", "client not authorized for client_credentials")
		return
	}

	reqScope := strings.TrimSpace(r.PostFormValue("scope"))
	var grantedScope string
	if reqScope == "" {
		grantedScope = strings.Join(client.Scopes, " ")
	} else {
		requested := strings.Fields(reqScope)
		for _, sc := range requested {
			if !slices.Contains(client.Scopes, sc) {
				writeOAuthError(w, http.StatusBadRequest, "invalid_scope", "disallowed scope: "+sc)
				return
			}
		}
		grantedScope = strings.Join(requested, " ")
	}

	aud, err := resolveAudience(client, requestedAudience(r))
	if err != nil {
		writeOAuthError(w, http.StatusBadRequest, "invalid_request", err.Error())
		return
	}

	now := time.Now().UTC()
	jti, err := randomToken(16)
	if err != nil {
		writeOAuthError(w, http.StatusInternalServerError, "server_error", "failed to generate jti")
		return
	}

	// M5: no user `sub`, no ID token, no refresh token; carries `client_id` and `aud`.
	claims := map[string]any{
		"iss":       s.cfg.Issuer,
		"aud":       aud,
		"exp":       now.Add(s.cfg.AccessTokenTTL).Unix(),
		"iat":       now.Unix(),
		"jti":       jti,
		"client_id": client.ID,
		"scope":     grantedScope,
	}
	at, err := s.keys.SignAccessToken(claims)
	if err != nil {
		writeOAuthError(w, http.StatusInternalServerError, "server_error", "failed to sign access token")
		return
	}

	s.audit(slog.LevelInfo, r, "token_issued", "success", client.ID, "", "grant_type=client_credentials")
	writeJSON(w, http.StatusOK, tokenResponse{
		AccessToken: at,
		TokenType:   "Bearer",
		ExpiresIn:   int64(s.cfg.AccessTokenTTL.Seconds()),
		Scope:       grantedScope,
	})
}

func (s *Server) mintUserTokens(client config.Client, user config.User, scope string, aud any, nonce string, authTime time.Time) (tokenResponse, error) {
	now := time.Now().UTC()
	jti, err := randomToken(16)
	if err != nil {
		return tokenResponse{}, err
	}

	accessClaims := map[string]any{
		"iss":                s.cfg.Issuer,
		"sub":                user.Sub,
		"aud":                aud,
		"exp":                now.Add(s.cfg.AccessTokenTTL).Unix(),
		"iat":                now.Unix(),
		"jti":                jti,
		"client_id":          client.ID,
		"scope":              scope,
		"preferred_username": user.PreferredUsername,
	}
	s.applyUserClaims(accessClaims, user, scope, false)

	at, err := s.keys.SignAccessToken(accessClaims)
	if err != nil {
		return tokenResponse{}, err
	}

	// ID token aud is ALWAYS client_id per OIDC Core §2.
	idClaims := map[string]any{
		"iss":       s.cfg.Issuer,
		"sub":       user.Sub,
		"aud":       client.ID,
		"exp":       now.Add(s.cfg.IDTokenTTL).Unix(),
		"iat":       now.Unix(),
		"auth_time": authTime.Unix(),
	}
	if nonce != "" {
		idClaims["nonce"] = nonce
	}
	s.applyUserClaims(idClaims, user, scope, false)

	idt, err := s.keys.SignIDToken(idClaims)
	if err != nil {
		return tokenResponse{}, err
	}

	return tokenResponse{
		AccessToken: at,
		TokenType:   "Bearer",
		ExpiresIn:   int64(s.cfg.AccessTokenTTL.Seconds()),
		IDToken:     idt,
		Scope:       scope,
	}, nil
}

func (s *Server) applyUserClaims(dst map[string]any, user config.User, scope string, strictUserinfo bool) {
	if hasScope(scope, "profile") {
		if user.PreferredUsername != "" {
			dst["preferred_username"] = user.PreferredUsername
		}
		if user.Name != "" {
			dst["name"] = user.Name
		}
	}
	if hasScope(scope, "email") && user.Email != "" {
		dst["email"] = user.Email
	}
	if len(user.Groups) > 0 && (hasScope(scope, "groups") || (!strictUserinfo && hasScope(scope, "profile"))) {
		dst["groups"] = user.Groups
	}
	for k, v := range user.Claims {
		dst[k] = v
	}
	if tenants := s.mapTenants(user); len(tenants) > 0 {
		dst["tenants"] = tenants
	}
}

func (s *Server) mapTenants(user config.User) []string {
	if len(s.cfg.TenantMappings) == 0 {
		return nil
	}
	var tenants []string
	for _, rule := range s.cfg.TenantMappings {
		if userMatchesClaim(user, rule.Claim, rule.Value) && !slices.Contains(tenants, rule.Tenant) {
			tenants = append(tenants, rule.Tenant)
		}
	}
	return tenants
}

func userMatchesClaim(u config.User, claim, want string) bool {
	switch claim {
	case "sub":
		return u.Sub == want
	case "preferred_username":
		return u.PreferredUsername == want
	case "email":
		return u.Email == want
	case "name":
		return u.Name == want
	case "groups":
		return slices.Contains(u.Groups, want)
	default:
		v, ok := u.Claims[claim]
		if !ok {
			return false
		}
		switch tv := v.(type) {
		case []any:
			for _, elem := range tv {
				if fmt.Sprint(elem) == want {
					return true
				}
			}
			return false
		case []string:
			return slices.Contains(tv, want)
		default:
			return fmt.Sprint(tv) == want
		}
	}
}

func requestedAudience(r *http.Request) string {
	if a := strings.TrimSpace(r.PostFormValue("audience")); a != "" {
		return a
	}
	return strings.TrimSpace(r.PostFormValue("resource"))
}

func resolveAudience(client config.Client, requested string) (any, error) {
	allowed := client.AllowedAudiences()
	if requested != "" {
		if !slices.Contains(allowed, requested) {
			return nil, fmt.Errorf("audience %q is not allowed for client %q", requested, client.ID)
		}
		return requested, nil
	}
	if len(allowed) == 1 {
		return allowed[0], nil
	}
	return allowed, nil
}

func verifyPKCES256(verifier, challenge string) bool {
	sum := sha256.Sum256([]byte(verifier))
	got := base64.RawURLEncoding.EncodeToString(sum[:])
	return subtle.ConstantTimeCompare([]byte(got), []byte(challenge)) == 1
}

func hasScope(scopeStr, want string) bool {
	return slices.Contains(strings.Fields(scopeStr), want)
}
