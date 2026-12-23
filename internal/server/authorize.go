package server

import (
	"log/slog"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/hamza-m-masood/tinyid/internal/config"
	"github.com/hamza-m-masood/tinyid/internal/storage"
)

// handleAuthorize implements RFC 6749 §4.1.1-4.1.2, RFC 7636 §4.3, and OIDC Core §3.1.2.
// Validation order is strict: client_id and redirect_uri are verified BEFORE any
// redirect happens, so invalid redirect targets render an HTML error page instead
// of becoming an open redirector.
func (s *Server) handleAuthorize(w http.ResponseWriter, r *http.Request) {
	if err := r.ParseForm(); err != nil {
		renderMessage(w, http.StatusBadRequest, "Authorization Error", "Malformed request parameters.")
		return
	}

	clientID := r.FormValue("client_id")
	redirectURI := r.FormValue("redirect_uri")
	responseType := r.FormValue("response_type")
	rawScope := r.FormValue("scope")
	state := r.FormValue("state")
	nonce := r.FormValue("nonce")
	codeChallenge := r.FormValue("code_challenge")
	codeChallengeMethod := r.FormValue("code_challenge_method")
	prompt := r.FormValue("prompt")

	setClientID(r, clientID)

	// Step 1: client_id must exist (HTML error on failure).
	client, ok := s.clients.GetClient(clientID)
	if !ok {
		s.audit(slog.LevelWarn, r, "authorize_error", "denied", clientID, "", "unknown client_id")
		renderMessage(w, http.StatusBadRequest, "Authorization Error", "Unknown client_id.")
		return
	}

	// Step 2: redirect_uri must exact-match a registered URI (HTML error on failure).
	if redirectURI == "" || !slices.Contains(client.RedirectURIs, redirectURI) {
		s.audit(slog.LevelWarn, r, "authorize_error", "denied", clientID, "", "invalid redirect_uri")
		renderMessage(w, http.StatusBadRequest, "Authorization Error", "Invalid or unregistered redirect_uri.")
		return
	}

	// From here on, redirect_uri is trusted; errors redirect back with error + state.
	// Step 3: response_type must be "code" and client must allow authorization_code.
	if responseType != "code" {
		s.redirectAuthError(w, r, redirectURI, state, clientID, "unsupported_response_type", "only response_type=code is supported")
		return
	}
	if !slices.Contains(client.GrantTypes, config.GrantAuthorizationCode) {
		s.redirectAuthError(w, r, redirectURI, state, clientID, "unauthorized_client", "client is not allowed to use authorization_code")
		return
	}

	// Step 4: scope must include "openid" and only request scopes allowed for this client.
	scopes := strings.Fields(rawScope)
	if !slices.Contains(scopes, "openid") {
		s.redirectAuthError(w, r, redirectURI, state, clientID, "invalid_scope", "scope must include openid")
		return
	}
	for _, sc := range scopes {
		if !slices.Contains(client.Scopes, sc) {
			s.redirectAuthError(w, r, redirectURI, state, clientID, "invalid_scope", "disallowed scope: "+sc)
			return
		}
	}

	// Step 5: PKCE (mandatory for public clients; S256 only when present).
	if client.IsPublic() && codeChallenge == "" {
		s.redirectAuthError(w, r, redirectURI, state, clientID, "invalid_request", "code_challenge is required for public clients")
		return
	}
	if codeChallenge != "" && codeChallengeMethod != "S256" {
		s.redirectAuthError(w, r, redirectURI, state, clientID, "invalid_request", "code_challenge_method must be S256")
		return
	}

	// Step 6: require an authenticated browser session (or prompt=login).
	sess, loggedIn := s.currentSession(r)
	if !loggedIn || prompt == "login" {
		if prompt == "none" {
			s.redirectAuthError(w, r, redirectURI, state, clientID, "login_required", "user authentication required")
			return
		}
		resumeURL := "/authorize?" + stripPromptLogin(r.Form).Encode()
		http.Redirect(w, r, "/login?return_to="+url.QueryEscape(resumeURL), http.StatusFound)
		return
	}

	// Step 7: issue single-use authorization code.
	code, err := randomToken(32)
	if err != nil {
		s.redirectAuthError(w, r, redirectURI, state, clientID, "server_error", "failed to generate authorization code")
		return
	}
	now := time.Now().UTC()
	if err := s.store.SaveAuthCode(r.Context(), storage.AuthCode{
		Code:                code,
		ClientID:            client.ID,
		RedirectURI:         redirectURI,
		Sub:                 sess.Sub,
		Scope:               strings.Join(scopes, " "),
		Nonce:               nonce,
		CodeChallenge:       codeChallenge,
		CodeChallengeMethod: codeChallengeMethod,
		AuthTime:            sess.AuthTime,
		ExpiresAt:           now.Add(s.cfg.CodeTTL),
	}); err != nil {
		s.redirectAuthError(w, r, redirectURI, state, clientID, "server_error", "failed to persist authorization code")
		return
	}

	s.audit(slog.LevelInfo, r, "authorize_code_issued", "success", client.ID, sess.Sub, "")

	dest, _ := url.Parse(redirectURI)
	q := dest.Query()
	q.Set("code", code)
	if state != "" {
		q.Set("state", state)
	}
	dest.RawQuery = q.Encode()
	http.Redirect(w, r, dest.String(), http.StatusFound)
}

func (s *Server) redirectAuthError(w http.ResponseWriter, r *http.Request, redirectURI, state, clientID, code, desc string) {
	s.audit(slog.LevelWarn, r, "authorize_error", "denied", clientID, "", code+": "+desc)
	dest, _ := url.Parse(redirectURI)
	q := dest.Query()
	q.Set("error", code)
	if desc != "" {
		q.Set("error_description", desc)
	}
	if state != "" {
		q.Set("state", state)
	}
	dest.RawQuery = q.Encode()
	http.Redirect(w, r, dest.String(), http.StatusFound)
}

func stripPromptLogin(vals url.Values) url.Values {
	out := make(url.Values, len(vals))
	for k, v := range vals {
		if k == "prompt" && len(v) == 1 && v[0] == "login" {
			continue
		}
		out[k] = v
	}
	return out
}
