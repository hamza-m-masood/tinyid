package rp

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"strings"
	"time"

	"github.com/go-jose/go-jose/v4"
)

type Discovery struct {
	Issuer                string `json:"issuer"`
	AuthorizationEndpoint string `json:"authorization_endpoint"`
	TokenEndpoint         string `json:"token_endpoint"`
	JWKSURI               string `json:"jwks_uri"`
	UserinfoEndpoint      string `json:"userinfo_endpoint"`
	EndSessionEndpoint    string `json:"end_session_endpoint"`
}

type TokenSet struct {
	AccessToken  string `json:"access_token"`
	TokenType    string `json:"token_type"`
	ExpiresIn    int64  `json:"expires_in"`
	IDToken      string `json:"id_token"`
	RefreshToken string `json:"refresh_token"`
	Scope        string `json:"scope"`
}

// Client exercises an OIDC provider as a relying party.
type Client struct {
	Issuer       string
	ClientID     string
	ClientSecret string
	RedirectURI  string
	Scope        string
	HTTPClient   *http.Client
}

func (c *Client) httpClient() *http.Client {
	if c.HTTPClient != nil {
		return c.HTTPClient
	}
	return http.DefaultClient
}

func (c *Client) Discover(ctx context.Context) (*Discovery, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.Issuer+"/.well-known/openid-configuration", nil)
	if err != nil {
		return nil, err
	}
	resp, err := c.httpClient().Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("discovery returned HTTP %d", resp.StatusCode)
	}
	var doc Discovery
	if err := json.NewDecoder(resp.Body).Decode(&doc); err != nil {
		return nil, err
	}
	if doc.Issuer != c.Issuer {
		return nil, fmt.Errorf("discovery issuer %q != expected %q", doc.Issuer, c.Issuer)
	}
	return &doc, nil
}

func (c *Client) FetchJWKS(ctx context.Context, jwksURI string) (*jose.JSONWebKeySet, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, jwksURI, nil)
	if err != nil {
		return nil, err
	}
	resp, err := c.httpClient().Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("jwks returned HTTP %d", resp.StatusCode)
	}
	var jwks jose.JSONWebKeySet
	if err := json.NewDecoder(resp.Body).Decode(&jwks); err != nil {
		return nil, err
	}
	return &jwks, nil
}

// StartAuth builds an authorization_code + PKCE (S256) authorize URL.
func (c *Client) StartAuth(disc *Discovery) (authURL, state, nonce, verifier string, err error) {
	if state, err = randB64(24); err != nil {
		return
	}
	if nonce, err = randB64(24); err != nil {
		return
	}
	if verifier, err = randB64(36); err != nil {
		return
	}
	sum := sha256.Sum256([]byte(verifier))
	challenge := base64.RawURLEncoding.EncodeToString(sum[:])

	scope := c.Scope
	if scope == "" {
		scope = "openid profile"
	}

	u, err := url.Parse(disc.AuthorizationEndpoint)
	if err != nil {
		return
	}
	q := u.Query()
	q.Set("client_id", c.ClientID)
	q.Set("redirect_uri", c.RedirectURI)
	q.Set("response_type", "code")
	q.Set("scope", scope)
	q.Set("state", state)
	q.Set("nonce", nonce)
	q.Set("code_challenge", challenge)
	q.Set("code_challenge_method", "S256")
	u.RawQuery = q.Encode()
	return u.String(), state, nonce, verifier, nil
}

func (c *Client) ExchangeCode(ctx context.Context, disc *Discovery, code, verifier string) (*TokenSet, error) {
	form := url.Values{
		"grant_type":    {"authorization_code"},
		"code":          {code},
		"redirect_uri":  {c.RedirectURI},
		"code_verifier": {verifier},
	}
	return c.postToken(ctx, disc.TokenEndpoint, form)
}

func (c *Client) Refresh(ctx context.Context, disc *Discovery, refreshToken string) (*TokenSet, error) {
	form := url.Values{
		"grant_type":    {"refresh_token"},
		"refresh_token": {refreshToken},
	}
	return c.postToken(ctx, disc.TokenEndpoint, form)
}

func (c *Client) postToken(ctx context.Context, endpoint string, form url.Values) (*TokenSet, error) {
	if c.ClientSecret == "" {
		form.Set("client_id", c.ClientID)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, strings.NewReader(form.Encode()))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	if c.ClientSecret != "" {
		req.SetBasicAuth(c.ClientID, c.ClientSecret)
	}
	resp, err := c.httpClient().Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, err
	}
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("token endpoint returned HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(body)))
	}
	var ts TokenSet
	if err := json.Unmarshal(body, &ts); err != nil {
		return nil, err
	}
	return &ts, nil
}

// VerifyIDToken validates signature (RS256 via JWKS), issuer, audience, expiry, and nonce.
func (c *Client) VerifyIDToken(jwks *jose.JSONWebKeySet, rawIDToken, expectedNonce string) (map[string]any, error) {
	jws, err := jose.ParseSigned(rawIDToken, []jose.SignatureAlgorithm{jose.RS256})
	if err != nil {
		return nil, fmt.Errorf("parse id_token: %w", err)
	}
	if len(jws.Signatures) == 0 {
		return nil, errors.New("id_token has no signatures")
	}

	kid := jws.Signatures[0].Header.KeyID
	candidates := jwks.Key(kid)
	if len(candidates) == 0 {
		return nil, fmt.Errorf("no JWKS key found for kid %q", kid)
	}

	var payload []byte
	for _, k := range candidates {
		if p, vErr := jws.Verify(k.Key); vErr == nil {
			payload = p
			break
		}
	}
	if payload == nil {
		return nil, errors.New("id_token signature verification failed")
	}

	var claims map[string]any
	if err := json.Unmarshal(payload, &claims); err != nil {
		return nil, err
	}
	if claims["iss"] != c.Issuer {
		return nil, fmt.Errorf("id_token iss = %v, want %q", claims["iss"], c.Issuer)
	}
	if claims["aud"] != c.ClientID {
		return nil, fmt.Errorf("id_token aud = %v, want %q", claims["aud"], c.ClientID)
	}
	expF, ok := claims["exp"].(float64)
	if !ok || time.Now().Unix() >= int64(expF) {
		return nil, errors.New("id_token is expired")
	}
	if expectedNonce != "" && claims["nonce"] != expectedNonce {
		return nil, fmt.Errorf("id_token nonce = %v, want %q", claims["nonce"], expectedNonce)
	}
	return claims, nil
}

func (c *Client) Userinfo(ctx context.Context, disc *Discovery, accessToken string) (map[string]any, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, disc.UserinfoEndpoint, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Authorization", "Bearer "+accessToken)
	resp, err := c.httpClient().Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("userinfo returned HTTP %d", resp.StatusCode)
	}
	var claims map[string]any
	if err := json.NewDecoder(resp.Body).Decode(&claims); err != nil {
		return nil, err
	}
	return claims, nil
}

// HeadlessFlow runs the complete OIDC flow (discovery -> authorize -> login ->
// code exchange -> ID token verification -> userinfo) without a real browser.
func (c *Client) HeadlessFlow(ctx context.Context, username, password string) (*TokenSet, map[string]any, map[string]any, error) {
	disc, err := c.Discover(ctx)
	if err != nil {
		return nil, nil, nil, err
	}
	jwks, err := c.FetchJWKS(ctx, disc.JWKSURI)
	if err != nil {
		return nil, nil, nil, err
	}
	authURL, state, nonce, verifier, err := c.StartAuth(disc)
	if err != nil {
		return nil, nil, nil, err
	}

	jar, _ := cookiejar.New(nil)
	browser := &http.Client{
		Transport: c.httpClient().Transport,
		Jar:       jar,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}

	// 1. Hit /authorize -> expect redirect to /login?return_to=...
	req, _ := http.NewRequestWithContext(ctx, http.MethodGet, authURL, nil)
	resp, err := browser.Do(req)
	if err != nil {
		return nil, nil, nil, err
	}
	resp.Body.Close()
	loc := resp.Header.Get("Location")
	if resp.StatusCode != http.StatusFound || !strings.HasPrefix(loc, "/login") {
		return nil, nil, nil, fmt.Errorf("expected redirect to /login, got %d %q", resp.StatusCode, loc)
	}
	loginURL, _ := url.Parse(loc)
	returnTo := loginURL.Query().Get("return_to")

	// 2. POST /login -> sets session cookie and redirects to return_to (/authorize?...).
	form := url.Values{"username": {username}, "password": {password}, "return_to": {returnTo}}
	loginReq, _ := http.NewRequestWithContext(ctx, http.MethodPost, c.Issuer+"/login", strings.NewReader(form.Encode()))
	loginReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	loginResp, err := browser.Do(loginReq)
	if err != nil {
		return nil, nil, nil, err
	}
	loginResp.Body.Close()
	if loginResp.StatusCode != http.StatusSeeOther {
		return nil, nil, nil, fmt.Errorf("login returned HTTP %d", loginResp.StatusCode)
	}

	// 3. Follow resume redirect to /authorize -> receive callback redirect with code + state.
	resumeReq, _ := http.NewRequestWithContext(ctx, http.MethodGet, c.Issuer+loginResp.Header.Get("Location"), nil)
	resumeResp, err := browser.Do(resumeReq)
	if err != nil {
		return nil, nil, nil, err
	}
	resumeResp.Body.Close()
	if resumeResp.StatusCode != http.StatusFound {
		return nil, nil, nil, fmt.Errorf("resumed /authorize returned HTTP %d", resumeResp.StatusCode)
	}
	cb, err := url.Parse(resumeResp.Header.Get("Location"))
	if err != nil {
		return nil, nil, nil, err
	}
	if errCode := cb.Query().Get("error"); errCode != "" {
		return nil, nil, nil, fmt.Errorf("authorize error %s: %s", errCode, cb.Query().Get("error_description"))
	}
	if cb.Query().Get("state") != state {
		return nil, nil, nil, fmt.Errorf("state mismatch: got %q, want %q", cb.Query().Get("state"), state)
	}

	// 4. Exchange code for tokens, verify ID token, fetch /userinfo.
	tokens, err := c.ExchangeCode(ctx, disc, cb.Query().Get("code"), verifier)
	if err != nil {
		return nil, nil, nil, err
	}
	idClaims, err := c.VerifyIDToken(jwks, tokens.IDToken, nonce)
	if err != nil {
		return nil, nil, nil, err
	}
	uiClaims, err := c.Userinfo(ctx, disc, tokens.AccessToken)
	if err != nil {
		return nil, nil, nil, err
	}
	return tokens, idClaims, uiClaims, nil
}

func randB64(n int) (string, error) {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(b), nil
}
