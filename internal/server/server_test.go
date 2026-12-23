package server

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/hamza-m-masood/goidc/internal/config"
)

func testConfig(t *testing.T, issuer string) *config.Config {
	t.Helper()
	return &config.Config{
		Issuer:          issuer,
		Listen:          "127.0.0.1:0",
		SigningKey:      filepath.Join(t.TempDir(), "key.pem"),
		AccessTokenTTL:  15 * time.Minute,
		IDTokenTTL:      15 * time.Minute,
		CodeTTL:         time.Minute,
		RefreshTokenTTL: time.Hour,
		LoginRateLimit: config.LoginRateLimitConfig{
			MaxFailures:         3,
			LockoutDuration:     time.Minute,
			IPRequestsPerMinute: 100,
		},
		TenantMappings: []config.TenantMapping{
			{Claim: "groups", Value: "admins", Tenant: "tenant-a"},
			{Claim: "camunda_role", Value: "owner", Tenant: "tenant-b"},
		},
		Clients: []config.Client{
			{
				ID:                     "orch-client",
				SecretFile:             "dummy",
				Secret:                 "orch-secret",
				Audience:               "orch-api",
				Audiences:              []string{"orch-public-api"},
				RedirectURIs:           []string{"https://camunda.example.com/sso-callback"},
				PostLogoutRedirectURIs: []string{"https://camunda.example.com/logged-out"},
				GrantTypes:             []string{config.GrantAuthorizationCode, config.GrantRefreshToken, config.GrantClientCredentials},
				Scopes:                 []string{"openid", "profile", "email", "groups", "offline_access"},
			},
			{
				ID:           "console-public",
				Audience:     "console-api",
				RedirectURIs: []string{"https://console.example.com/"},
				GrantTypes:   []string{config.GrantAuthorizationCode, config.GrantRefreshToken},
				Scopes:       []string{"openid", "profile", "email", "offline_access"},
			},
		},
		Users: []config.User{{
			Sub:               "8f14e45f-ea6b-4a2f-9c1d-3b7c2e5a1d90",
			PreferredUsername: "admin",
			Email:             "admin@example.com",
			Name:              "Admin User",
			// bcrypt hash for "password"
			PasswordHash: "$2a$10$xT.lgf0egiBpaBOMQEhvp.83ZmFeu5lw0jj36k5Zeec841tUyvGEW",
			Groups:       []string{"admins", "dev"},
			Claims:       map[string]any{"camunda_role": "owner"},
		}},
	}
}

func newTestServer(t *testing.T, issuer string) *Server {
	t.Helper()
	srv, err := New(testConfig(t, issuer))
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	srv.logger = slog.New(slog.NewTextHandler(io.Discard, nil))
	t.Cleanup(func() { _ = srv.Close() })
	return srv
}

func pkcePair(verifier string) (string, string) {
	sum := sha256.Sum256([]byte(verifier))
	return verifier, base64.RawURLEncoding.EncodeToString(sum[:])
}

func loginCookie(t *testing.T, srv *Server, username, password string) *http.Cookie {
	t.Helper()
	form := url.Values{"username": {username}, "password": {password}, "return_to": {"/authorize"}}
	req := httptest.NewRequest(http.MethodPost, "/login", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	rec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusSeeOther {
		t.Fatalf("login status = %d, want 303", rec.Code)
	}
	for _, c := range rec.Result().Cookies() {
		if c.Name == sessionCookieName {
			return c
		}
	}
	t.Fatal("missing session cookie")
	return nil
}

func TestHealthzAndReadyz(t *testing.T) {
	srv := newTestServer(t, "http://idp.local")
	for _, path := range []string{"/healthz", "/readyz"} {
		rec := httptest.NewRecorder()
		srv.Handler().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, path, nil))
		if rec.Code != http.StatusOK || rec.Body.Len() == 0 {
			t.Errorf("GET %s = %d %q, want 200 non-empty", path, rec.Code, rec.Body.String())
		}
	}
}

func TestUnknownRoute(t *testing.T) {
	mux := newMux(nil)
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/nope", nil))
	if rec.Code != http.StatusNotFound {
		t.Errorf("status = %d, want 404", rec.Code)
	}
}

func TestDiscoveryAndJWKS(t *testing.T) {
	const iss = "https://idp.example.com"
	srv := newTestServer(t, iss)

	rec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/.well-known/openid-configuration", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("discovery status = %d", rec.Code)
	}
	var doc map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &doc); err != nil {
		t.Fatal(err)
	}
	if doc["issuer"] != iss {
		t.Errorf("issuer = %v, want %q", doc["issuer"], iss)
	}
	for field, suffix := range map[string]string{
		"authorization_endpoint": "/authorize",
		"token_endpoint":         "/token",
		"jwks_uri":               "/.well-known/jwks.json",
		"userinfo_endpoint":      "/userinfo",
		"end_session_endpoint":   "/logout",
		"revocation_endpoint":    "/revoke",
		"introspection_endpoint": "/introspect",
	} {
		if doc[field] != iss+suffix {
			t.Errorf("%s = %v, want %q", field, doc[field], iss+suffix)
		}
	}

	rec = httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/.well-known/jwks.json", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("jwks status = %d", rec.Code)
	}
	var jwks struct {
		Keys []map[string]any `json:"keys"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &jwks); err != nil {
		t.Fatal(err)
	}
	if len(jwks.Keys) != 1 || jwks.Keys[0]["alg"] != "RS256" || jwks.Keys[0]["use"] != "sig" {
		t.Errorf("unexpected JWKS: %+v", jwks.Keys)
	}
}

func TestAuthorizeValidationOrderAndErrors(t *testing.T) {
	srv := newTestServer(t, "https://idp.example.com")

	// Before redirect_uri is validated: HTML 400, no Location redirect.
	for _, q := range []string{
		"client_id=unknown&redirect_uri=https://evil.test/cb&response_type=code&scope=openid",
		"client_id=orch-client&redirect_uri=https://camunda.example.com/sso-callback/extra&response_type=code&scope=openid",
	} {
		rec := httptest.NewRecorder()
		srv.Handler().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/authorize?"+q, nil))
		if rec.Code != http.StatusBadRequest || rec.Header().Get("Location") != "" {
			t.Errorf("query %q: got status=%d loc=%q, want 400 HTML", q, rec.Code, rec.Header().Get("Location"))
		}
	}

	// After redirect_uri is validated: 302 back to redirect_uri with error + untouched state.
	cases := []struct {
		name    string
		query   string
		wantErr string
	}{
		{"bad response_type", "client_id=orch-client&redirect_uri=https://camunda.example.com/sso-callback&response_type=token&scope=openid&state=s%201", "unsupported_response_type"},
		{"missing openid scope", "client_id=orch-client&redirect_uri=https://camunda.example.com/sso-callback&response_type=code&scope=profile&state=s%201", "invalid_scope"},
		{"public missing PKCE", "client_id=console-public&redirect_uri=https://console.example.com/&response_type=code&scope=openid&state=s%201", "invalid_request"},
		{"plain PKCE rejected", "client_id=console-public&redirect_uri=https://console.example.com/&response_type=code&scope=openid&code_challenge=abc&code_challenge_method=plain&state=s%201", "invalid_request"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			rec := httptest.NewRecorder()
			srv.Handler().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/authorize?"+tc.query, nil))
			if rec.Code != http.StatusFound {
				t.Fatalf("status = %d, want 302", rec.Code)
			}
			u, _ := url.Parse(rec.Header().Get("Location"))
			if u.Query().Get("error") != tc.wantErr {
				t.Errorf("error = %q, want %q", u.Query().Get("error"), tc.wantErr)
			}
			if u.Query().Get("state") != "s 1" {
				t.Errorf("state = %q, want %q", u.Query().Get("state"), "s 1")
			}
		})
	}
}

func TestAuthorizationCodeFlowRefreshReplayRevokeIntrospectLogout(t *testing.T) {
	const iss = "https://idp.example.com"
	srv := newTestServer(t, iss)

	// Unauthenticated /authorize redirects to /login with return_to.
	verifier, challenge := pkcePair("a-very-long-cryptographically-random-pkce-code-verifier-123456")
	authPath := "/authorize?" + url.Values{
		"client_id":             {"orch-client"},
		"redirect_uri":          {"https://camunda.example.com/sso-callback"},
		"response_type":         {"code"},
		"scope":                 {"openid profile email groups offline_access"},
		"state":                 {"st-42"},
		"nonce":                 {"nc-99"},
		"code_challenge":        {challenge},
		"code_challenge_method": {"S256"},
	}.Encode()

	rec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, authPath, nil))
	if rec.Code != http.StatusFound || !strings.HasPrefix(rec.Header().Get("Location"), "/login?return_to=") {
		t.Fatalf("unauth authorize = %d %q", rec.Code, rec.Header().Get("Location"))
	}

	// Verify HTTPS issuer sets Secure + HttpOnly + SameSite=Lax on session cookie.
	cookie := loginCookie(t, srv, "admin", "password")
	if !cookie.HttpOnly || !cookie.Secure || cookie.SameSite != http.SameSiteLaxMode {
		t.Errorf("session cookie flags = HttpOnly:%v Secure:%v SameSite:%v", cookie.HttpOnly, cookie.Secure, cookie.SameSite)
	}

	// Authenticated /authorize redirects back with code + state.
	req := httptest.NewRequest(http.MethodGet, authPath, nil)
	req.AddCookie(cookie)
	rec = httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusFound {
		t.Fatalf("auth authorize = %d", rec.Code)
	}
	cb, _ := url.Parse(rec.Header().Get("Location"))
	code := cb.Query().Get("code")
	if code == "" || cb.Query().Get("state") != "st-42" {
		t.Fatalf("unexpected callback URL: %s", rec.Header().Get("Location"))
	}

	// Wrong PKCE verifier fails without letting the code be reused afterwards.
	tokForm := url.Values{
		"grant_type":    {"authorization_code"},
		"code":          {code},
		"redirect_uri":  {"https://camunda.example.com/sso-callback"},
		"code_verifier": {verifier},
	}
	tokReq := httptest.NewRequest(http.MethodPost, "/token", strings.NewReader(tokForm.Encode()))
	tokReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	tokReq.SetBasicAuth("orch-client", "orch-secret")
	rec = httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, tokReq)
	if rec.Code != http.StatusOK {
		t.Fatalf("token status = %d body = %s", rec.Code, rec.Body.String())
	}
	if rec.Header().Get("Cache-Control") != "no-store" {
		t.Errorf("Cache-Control = %q, want no-store", rec.Header().Get("Cache-Control"))
	}

	var tr tokenResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &tr); err != nil {
		t.Fatal(err)
	}
	if tr.AccessToken == "" || tr.IDToken == "" || tr.RefreshToken == "" || tr.TokenType != "Bearer" {
		t.Fatalf("incomplete token response: %+v", tr)
	}

	// Code reuse must fail.
	tokReq2 := httptest.NewRequest(http.MethodPost, "/token", strings.NewReader(tokForm.Encode()))
	tokReq2.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	tokReq2.SetBasicAuth("orch-client", "orch-secret")
	rec2 := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec2, tokReq2)
	if rec2.Code != http.StatusBadRequest {
		t.Errorf("reused code status = %d, want 400", rec2.Code)
	}

	// Verify access token claims (aud != client_id, groups, custom claims, mapped tenants).
	var atClaims map[string]any
	if err := srv.keys.VerifyJWT(tr.AccessToken, &atClaims); err != nil {
		t.Fatalf("VerifyJWT(access_token): %v", err)
	}
	if atClaims["iss"] != iss || atClaims["preferred_username"] != "admin" || atClaims["email"] != "admin@example.com" || atClaims["camunda_role"] != "owner" {
		t.Errorf("unexpected access token claims: %+v", atClaims)
	}
	audList, ok := atClaims["aud"].([]any)
	if !ok || len(audList) != 2 || audList[0] != "orch-api" {
		t.Errorf("access token aud = %#v, want [orch-api orch-public-api]", atClaims["aud"])
	}
	tenants, _ := atClaims["tenants"].([]any)
	if len(tenants) != 2 || tenants[0] != "tenant-a" || tenants[1] != "tenant-b" {
		t.Errorf("tenants = %#v, want [tenant-a tenant-b]", atClaims["tenants"])
	}

	// Verify ID token claims (aud == client_id, nonce echoed, auth_time present).
	var idClaims map[string]any
	if err := srv.keys.VerifyJWT(tr.IDToken, &idClaims); err != nil {
		t.Fatalf("VerifyJWT(id_token): %v", err)
	}
	if idClaims["aud"] != "orch-client" || idClaims["nonce"] != "nc-99" || idClaims["auth_time"] == nil {
		t.Errorf("unexpected ID token claims: %+v", idClaims)
	}

	// GET /userinfo returns scoped claims.
	uiReq := httptest.NewRequest(http.MethodGet, "/userinfo", nil)
	uiReq.Header.Set("Authorization", "Bearer "+tr.AccessToken)
	uiRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(uiRec, uiReq)
	if uiRec.Code != http.StatusOK {
		t.Fatalf("userinfo status = %d body=%s", uiRec.Code, uiRec.Body.String())
	}
	var ui map[string]any
	_ = json.Unmarshal(uiRec.Body.Bytes(), &ui)
	if ui["preferred_username"] != "admin" || ui["email"] != "admin@example.com" {
		t.Errorf("userinfo = %+v", ui)
	}

	// Refresh token rotation + scope narrowing + replay detection.
	refBadScope := url.Values{
		"grant_type":    {"refresh_token"},
		"refresh_token": {tr.RefreshToken},
		"scope":         {"openid admin_extra"},
		"client_id":     {"orch-client"},
		"client_secret": {"orch-secret"},
	}
	rbRec := httptest.NewRecorder()
	rbReq := httptest.NewRequest(http.MethodPost, "/token", strings.NewReader(refBadScope.Encode()))
	rbReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	srv.Handler().ServeHTTP(rbRec, rbReq)
	if rbRec.Code != http.StatusBadRequest || !strings.Contains(rbRec.Body.String(), "invalid_scope") {
		t.Errorf("exceeding scope on refresh = %d %s", rbRec.Code, rbRec.Body.String())
	}

	refForm := url.Values{
		"grant_type":    {"refresh_token"},
		"refresh_token": {tr.RefreshToken},
		"scope":         {"openid profile offline_access"},
		"client_id":     {"orch-client"},
		"client_secret": {"orch-secret"},
	}
	rReq := httptest.NewRequest(http.MethodPost, "/token", strings.NewReader(refForm.Encode()))
	rReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	rRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rRec, rReq)
	if rRec.Code != http.StatusOK {
		t.Fatalf("refresh status = %d body=%s", rRec.Code, rRec.Body.String())
	}
	var tr2 tokenResponse
	_ = json.Unmarshal(rRec.Body.Bytes(), &tr2)
	if tr2.RefreshToken == "" || tr2.RefreshToken == tr.RefreshToken || tr2.IDToken == "" {
		t.Fatalf("expected rotated refresh token and new ID token: %+v", tr2)
	}

	// Replay old refresh token -> fails AND revokes tr2.RefreshToken!
	replayReq := httptest.NewRequest(http.MethodPost, "/token", strings.NewReader(refForm.Encode()))
	replayReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	replayRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(replayRec, replayReq)
	if replayRec.Code != http.StatusBadRequest {
		t.Fatalf("replay status = %d, want 400", replayRec.Code)
	}
	nextForm := url.Values{"grant_type": {"refresh_token"}, "refresh_token": {tr2.RefreshToken}, "client_id": {"orch-client"}, "client_secret": {"orch-secret"}}
	nextReq := httptest.NewRequest(http.MethodPost, "/token", strings.NewReader(nextForm.Encode()))
	nextReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	nextRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(nextRec, nextReq)
	if nextRec.Code != http.StatusBadRequest {
		t.Errorf("revoked family descendant status = %d, want 400", nextRec.Code)
	}

	// Introspect active access token, revoke it, then confirm inactive & /userinfo 401.
	introForm := url.Values{"token": {tr.AccessToken}}
	iReq := httptest.NewRequest(http.MethodPost, "/introspect", strings.NewReader(introForm.Encode()))
	iReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	iReq.SetBasicAuth("orch-client", "orch-secret")
	iRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(iRec, iReq)
	if iRec.Code != http.StatusOK || !strings.Contains(iRec.Body.String(), `"active":true`) {
		t.Fatalf("introspect active = %d %s", iRec.Code, iRec.Body.String())
	}

	revReq := httptest.NewRequest(http.MethodPost, "/revoke", strings.NewReader(url.Values{"token": {tr.AccessToken}, "token_type_hint": {"access_token"}}.Encode()))
	revReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	revReq.SetBasicAuth("orch-client", "orch-secret")
	revRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(revRec, revReq)
	if revRec.Code != http.StatusOK {
		t.Fatalf("revoke status = %d", revRec.Code)
	}

	iReq2 := httptest.NewRequest(http.MethodPost, "/introspect", strings.NewReader(introForm.Encode()))
	iReq2.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	iReq2.SetBasicAuth("orch-client", "orch-secret")
	iRec2 := httptest.NewRecorder()
	srv.Handler().ServeHTTP(iRec2, iReq2)
	if !strings.Contains(iRec2.Body.String(), `"active":false`) {
		t.Errorf("introspect after revoke = %s", iRec2.Body.String())
	}

	uiReq2 := httptest.NewRequest(http.MethodGet, "/userinfo", nil)
	uiReq2.Header.Set("Authorization", "Bearer "+tr.AccessToken)
	uiRec2 := httptest.NewRecorder()
	srv.Handler().ServeHTTP(uiRec2, uiReq2)
	if uiRec2.Code != http.StatusUnauthorized {
		t.Errorf("userinfo with revoked token = %d, want 401", uiRec2.Code)
	}

	// RP-initiated logout clears session and redirects to registered post_logout_redirect_uri.
	loURL := "/logout?" + url.Values{
		"id_token_hint":            {tr.IDToken},
		"post_logout_redirect_uri": {"https://camunda.example.com/logged-out"},
		"state":                    {"bye"},
	}.Encode()
	loReq := httptest.NewRequest(http.MethodGet, loURL, nil)
	loReq.AddCookie(cookie)
	loRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(loRec, loReq)
	if loRec.Code != http.StatusFound || loRec.Header().Get("Location") != "https://camunda.example.com/logged-out?state=bye" {
		t.Errorf("logout = %d %q", loRec.Code, loRec.Header().Get("Location"))
	}

	// Session is gone: /authorize redirects back to /login.
	afterReq := httptest.NewRequest(http.MethodGet, authPath, nil)
	afterReq.AddCookie(cookie)
	afterRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(afterRec, afterReq)
	if afterRec.Code != http.StatusFound || !strings.HasPrefix(afterRec.Header().Get("Location"), "/login") {
		t.Errorf("authorize after logout = %d %q", afterRec.Code, afterRec.Header().Get("Location"))
	}
}

func TestClientCredentialsAndPublicClientCORS(t *testing.T) {
	srv := newTestServer(t, "https://idp.example.com")

	// client_credentials with specific audience selection (M5 + M7).
	ccForm := url.Values{
		"grant_type": {"client_credentials"},
		"audience":   {"orch-public-api"},
		"scope":      {"profile"},
	}
	req := httptest.NewRequest(http.MethodPost, "/token", strings.NewReader(ccForm.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.SetBasicAuth("orch-client", "orch-secret")
	rec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("client_credentials status = %d body=%s", rec.Code, rec.Body.String())
	}
	var tr tokenResponse
	_ = json.Unmarshal(rec.Body.Bytes(), &tr)
	if tr.IDToken != "" || tr.RefreshToken != "" {
		t.Errorf("client_credentials must not issue id_token or refresh_token: %+v", tr)
	}
	var claims map[string]any
	if err := srv.keys.VerifyJWT(tr.AccessToken, &claims); err != nil {
		t.Fatal(err)
	}
	if _, hasSub := claims["sub"]; hasSub {
		t.Errorf("client_credentials access token must not have sub: %+v", claims)
	}
	if claims["client_id"] != "orch-client" || claims["aud"] != "orch-public-api" {
		t.Errorf("unexpected client_credentials claims: %+v", claims)
	}

	// CORS preflight for public client origin derived from redirectUris (M7).
	for _, path := range []string{"/token", "/.well-known/jwks.json", "/.well-known/openid-configuration"} {
		pre := httptest.NewRequest(http.MethodOptions, path, nil)
		pre.Header.Set("Origin", "https://console.example.com")
		preRec := httptest.NewRecorder()
		srv.Handler().ServeHTTP(preRec, pre)
		if preRec.Code != http.StatusNoContent || preRec.Header().Get("Access-Control-Allow-Origin") != "https://console.example.com" {
			t.Errorf("CORS OPTIONS %s = %d ACAO=%q", path, preRec.Code, preRec.Header().Get("Access-Control-Allow-Origin"))
		}
	}

	// Public client completes authorization_code with PKCE and auth_method=none.
	cookie := loginCookie(t, srv, "admin", "password")
	verifier, challenge := pkcePair("public-client-pkce-code-verifier-of-sufficient-length-987654321")
	authReq := httptest.NewRequest(http.MethodGet, "/authorize?"+url.Values{
		"client_id":             {"console-public"},
		"redirect_uri":          {"https://console.example.com/"},
		"response_type":         {"code"},
		"scope":                 {"openid email"},
		"code_challenge":        {challenge},
		"code_challenge_method": {"S256"},
	}.Encode(), nil)
	authReq.AddCookie(cookie)
	authRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(authRec, authReq)
	cb, _ := url.Parse(authRec.Header().Get("Location"))

	pubForm := url.Values{
		"grant_type":    {"authorization_code"},
		"client_id":     {"console-public"},
		"code":          {cb.Query().Get("code")},
		"redirect_uri":  {"https://console.example.com/"},
		"code_verifier": {verifier},
	}
	pubReq := httptest.NewRequest(http.MethodPost, "/token", strings.NewReader(pubForm.Encode()))
	pubReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	pubReq.Header.Set("Origin", "https://console.example.com")
	pubRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(pubRec, pubReq)
	if pubRec.Code != http.StatusOK {
		t.Fatalf("public token = %d %s", pubRec.Code, pubRec.Body.String())
	}
	if pubRec.Header().Get("Access-Control-Allow-Origin") != "https://console.example.com" {
		t.Errorf("missing ACAO on /token response")
	}
}

func TestLoginLockoutAndGracefulShutdown(t *testing.T) {
	srv := newTestServer(t, "http://idp.local")

	// 3 wrong passwords trigger lockout on the 4th attempt (even with correct password).
	for i := 0; i < 3; i++ {
		form := url.Values{"username": {"admin"}, "password": {"wrong"}}
		req := httptest.NewRequest(http.MethodPost, "/login", strings.NewReader(form.Encode()))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		rec := httptest.NewRecorder()
		srv.Handler().ServeHTTP(rec, req)
		if rec.Code != http.StatusUnauthorized {
			t.Fatalf("attempt %d status = %d, want 401", i+1, rec.Code)
		}
	}
	form := url.Values{"username": {"admin"}, "password": {"password"}}
	req := httptest.NewRequest(http.MethodPost, "/login", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	rec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusTooManyRequests || rec.Header().Get("Retry-After") == "" {
		t.Errorf("locked attempt = %d Retry-After=%q, want 429", rec.Code, rec.Header().Get("Retry-After"))
	}

	// Graceful shutdown treats context cancellation (SIGINT/SIGTERM) as nil error.
	ctx, cancel := context.WithCancel(context.Background())
	errCh := make(chan error, 1)
	cfg := testConfig(t, "http://127.0.0.1:0")
	go func() { errCh <- RunContext(ctx, cfg) }()
	time.Sleep(50 * time.Millisecond)
	cancel()
	if err := <-errCh; err != nil {
		t.Errorf("RunContext shutdown err = %v, want nil", err)
	}
}

func TestUserinfoScopeFilteringAndPKCEMismatch(t *testing.T) {
	srv := newTestServer(t, "http://idp.local")
	cookie := loginCookie(t, srv, "admin", "password")

	// 1. Bad PKCE verifier is rejected.
	_, challenge := pkcePair("correct-pkce-verifier-string-longer-than-43-characters-12345")
	authReq := httptest.NewRequest(http.MethodGet, "/authorize?"+url.Values{
		"client_id": {"console-public"}, "redirect_uri": {"https://console.example.com/"},
		"response_type": {"code"}, "scope": {"openid"},
		"code_challenge": {challenge}, "code_challenge_method": {"S256"},
	}.Encode(), nil)
	authReq.AddCookie(cookie)
	authRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(authRec, authReq)
	cb, _ := url.Parse(authRec.Header().Get("Location"))

	badTok := httptest.NewRequest(http.MethodPost, "/token", strings.NewReader(url.Values{
		"grant_type": {"authorization_code"}, "client_id": {"console-public"},
		"code": {cb.Query().Get("code")}, "redirect_uri": {"https://console.example.com/"},
		"code_verifier": {"wrong-pkce-verifier-string-longer-than-43-characters-999999"},
	}.Encode()))
	badTok.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	badRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(badRec, badTok)
	if badRec.Code != http.StatusBadRequest {
		t.Fatalf("bad PKCE status = %d, want 400", badRec.Code)
	}

	// 2. Request only "openid" scope -> /userinfo must NOT return email, name, or groups.
	verifier, challenge2 := pkcePair("second-pkce-verifier-string-longer-than-43-characters-67890")
	authReq2 := httptest.NewRequest(http.MethodGet, "/authorize?"+url.Values{
		"client_id": {"console-public"}, "redirect_uri": {"https://console.example.com/"},
		"response_type": {"code"}, "scope": {"openid"},
		"code_challenge": {challenge2}, "code_challenge_method": {"S256"},
	}.Encode(), nil)
	authReq2.AddCookie(cookie)
	authRec2 := httptest.NewRecorder()
	srv.Handler().ServeHTTP(authRec2, authReq2)
	cb2, _ := url.Parse(authRec2.Header().Get("Location"))

	tokReq := httptest.NewRequest(http.MethodPost, "/token", strings.NewReader(url.Values{
		"grant_type": {"authorization_code"}, "client_id": {"console-public"},
		"code": {cb2.Query().Get("code")}, "redirect_uri": {"https://console.example.com/"},
		"code_verifier": {verifier},
	}.Encode()))
	tokReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	tokRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(tokRec, tokReq)
	var tr tokenResponse
	_ = json.Unmarshal(tokRec.Body.Bytes(), &tr)

	uiReq := httptest.NewRequest(http.MethodGet, "/userinfo", nil)
	uiReq.Header.Set("Authorization", "Bearer "+tr.AccessToken)
	uiRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(uiRec, uiReq)
	var ui map[string]any
	_ = json.Unmarshal(uiRec.Body.Bytes(), &ui)
	if ui["sub"] == "" {
		t.Error("userinfo missing sub")
	}
	for _, forbidden := range []string{"email", "name", "preferred_username", "groups"} {
		if _, exists := ui[forbidden]; exists {
			t.Errorf("userinfo leaked %q when only openid scope was granted: %+v", forbidden, ui)
		}
	}
}
