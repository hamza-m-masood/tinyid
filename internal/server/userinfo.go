package server

import (
	"context"
	"log/slog"
	"net/http"
	"strings"
	"time"

	"github.com/hamza-m-masood/tinyid/internal/storage"
)

type jwtAccessClaims struct {
	Iss               string `json:"iss"`
	Sub               string `json:"sub"`
	Aud               any    `json:"aud"`
	Exp               int64  `json:"exp"`
	Iat               int64  `json:"iat"`
	JTI               string `json:"jti"`
	ClientID          string `json:"client_id"`
	Scope             string `json:"scope"`
	PreferredUsername string `json:"preferred_username"`
}

func (s *Server) verifyAccessToken(ctx context.Context, raw string) (jwtAccessClaims, bool) {
	var c jwtAccessClaims
	if err := s.keys.VerifyJWT(raw, &c); err != nil {
		return jwtAccessClaims{}, false
	}
	if c.Iss != s.cfg.Issuer || time.Now().Unix() >= c.Exp {
		return jwtAccessClaims{}, false
	}
	if c.JTI != "" {
		if revoked, err := s.store.IsJTIRevoked(ctx, c.JTI); err != nil || revoked {
			return jwtAccessClaims{}, false
		}
	}
	return c, true
}

// handleUserinfo implements OIDC Core §5.3.
func (s *Server) handleUserinfo(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	auth := r.Header.Get("Authorization")
	raw, ok := strings.CutPrefix(auth, "Bearer ")
	if !ok || raw == "" {
		w.Header().Set("WWW-Authenticate", `Bearer error="invalid_token"`)
		writeOAuthError(w, http.StatusUnauthorized, "invalid_token", "missing bearer token")
		return
	}

	claims, valid := s.verifyAccessToken(r.Context(), raw)
	if !valid || claims.Sub == "" || !hasScope(claims.Scope, "openid") {
		w.Header().Set("WWW-Authenticate", `Bearer error="invalid_token"`)
		writeOAuthError(w, http.StatusUnauthorized, "invalid_token", "invalid or expired access token")
		return
	}
	setClientID(r, claims.ClientID)

	user, found := s.users.GetUserBySub(claims.Sub)
	if !found {
		w.Header().Set("WWW-Authenticate", `Bearer error="invalid_token"`)
		writeOAuthError(w, http.StatusUnauthorized, "invalid_token", "user not found")
		return
	}

	resp := map[string]any{"sub": user.Sub}
	s.applyUserClaims(resp, user, claims.Scope, true)
	writeJSON(w, http.StatusOK, resp)
}

// handleRevoke implements RFC 7009 token revocation.
func (s *Server) handleRevoke(w http.ResponseWriter, r *http.Request) {
	if err := r.ParseForm(); err != nil {
		writeOAuthError(w, http.StatusBadRequest, "invalid_request", "malformed form body")
		return
	}
	client, ok := s.authenticateClient(w, r, true)
	if !ok {
		return
	}
	tok := r.PostFormValue("token")
	if tok == "" {
		writeOAuthError(w, http.StatusBadRequest, "invalid_request", "token is required")
		return
	}
	hint := r.PostFormValue("token_type_hint")

	tryRefresh := func() bool {
		revoked, err := s.store.RevokeRefreshToken(r.Context(), storage.HashToken(tok), client.ID)
		return err == nil && revoked
	}
	tryAccess := func() bool {
		c, valid := s.verifyAccessToken(r.Context(), tok)
		if !valid || c.ClientID != client.ID || c.JTI == "" {
			return false
		}
		return s.store.RevokeJTI(r.Context(), c.JTI, time.Unix(c.Exp, 0).UTC()) == nil
	}

	if hint == "access_token" {
		if !tryAccess() {
			tryRefresh()
		}
	} else {
		if !tryRefresh() {
			tryAccess()
		}
	}

	s.audit(slog.LevelInfo, r, "token_revoked", "success", client.ID, "", hint)
	// Per RFC 7009 §2.2, unknown/invalid tokens still return 200 OK.
	w.WriteHeader(http.StatusOK)
}

// handleIntrospect implements RFC 7662 token introspection.
func (s *Server) handleIntrospect(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Pragma", "no-cache")

	if err := r.ParseForm(); err != nil {
		writeOAuthError(w, http.StatusBadRequest, "invalid_request", "malformed form body")
		return
	}
	client, ok := s.authenticateClient(w, r, false)
	if !ok {
		return
	}
	tok := r.PostFormValue("token")
	if tok == "" {
		writeOAuthError(w, http.StatusBadRequest, "invalid_request", "token is required")
		return
	}

	s.audit(slog.LevelInfo, r, "token_introspected", "success", client.ID, "", "")

	if c, valid := s.verifyAccessToken(r.Context(), tok); valid {
		resp := map[string]any{
			"active":     true,
			"scope":      c.Scope,
			"client_id":  c.ClientID,
			"token_type": "Bearer",
			"exp":        c.Exp,
			"iat":        c.Iat,
			"aud":        c.Aud,
			"iss":        c.Iss,
			"jti":        c.JTI,
		}
		if c.Sub != "" {
			resp["sub"] = c.Sub
		}
		if c.PreferredUsername != "" {
			resp["username"] = c.PreferredUsername
		}
		writeJSON(w, http.StatusOK, resp)
		return
	}

	if rt, err := s.store.GetRefreshToken(r.Context(), storage.HashToken(tok)); err == nil &&
		!rt.Used && !rt.Revoked && time.Now().Before(rt.ExpiresAt) {
		writeJSON(w, http.StatusOK, map[string]any{
			"active":     true,
			"scope":      rt.Scope,
			"client_id":  rt.ClientID,
			"token_type": "refresh_token",
			"exp":        rt.ExpiresAt.Unix(),
			"sub":        rt.Sub,
			"iss":        s.cfg.Issuer,
		})
		return
	}

	writeJSON(w, http.StatusOK, map[string]any{"active": false})
}
