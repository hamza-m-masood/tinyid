package config

import (
	"errors"
	"fmt"
	"net"
	"net/url"
	"slices"
	"strings"
	"time"
)

// Grant types goidc understands.
const (
	GrantAuthorizationCode = "authorization_code"
	GrantRefreshToken      = "refresh_token"
	GrantClientCredentials = "client_credentials"
)

const scopeOpenID = "openid"

// maxCodeTTL is the ceiling RFC 6749 §4.1.2 recommends for authorization code
// lifetime. A long-lived code is a real vulnerability, and it is exactly the
// knob someone reaches for to paper over a flaky test.
const maxCodeTTL = 10 * time.Minute

// validate reports every problem with cfg at once, joined into a single error.
//
// It is deliberately pure: no disk, no network, no mutation of cfg. Reading
// secretFile and generating a missing signing key are Load's and the server's
// jobs respectively, which keeps this function trivially table-testable.
func validate(cfg Config) error {
	var errs []error
	errs = append(errs, validateIssuer(cfg.Issuer)...)
	errs = append(errs, validateListen(cfg.Listen)...)
	errs = append(errs, validateRuntime(cfg)...)
	errs = append(errs, validateStorage(cfg.Storage)...)
	errs = append(errs, validateTenantMappings(cfg.TenantMappings)...)
	errs = append(errs, validateClients(cfg.Clients)...)
	errs = append(errs, validateUsers(cfg.Users)...)
	return errors.Join(errs...)
}

func validateIssuer(raw string) []error {
	if raw == "" {
		return []error{errors.New("issuer is required")}
	}

	u, err := url.Parse(raw)
	if err != nil {
		return []error{fmt.Errorf("issuer %q is not a valid URL: %w", raw, err)}
	}

	var errs []error
	if u.Scheme != "http" && u.Scheme != "https" {
		errs = append(errs, fmt.Errorf("issuer %q must use scheme http or https, got %q", raw, u.Scheme))
	}
	if u.Host == "" {
		errs = append(errs, fmt.Errorf("issuer %q has no host", raw))
	}
	if strings.HasSuffix(raw, "/") {
		errs = append(errs, fmt.Errorf("issuer %q must not end in a trailing slash: it is compared byte-for-byte against the discovery document", raw))
	}
	if u.RawQuery != "" {
		errs = append(errs, fmt.Errorf("issuer %q must not contain a query string", raw))
	}
	if u.Fragment != "" {
		errs = append(errs, fmt.Errorf("issuer %q must not contain a fragment", raw))
	}
	if u.User != nil {
		errs = append(errs, fmt.Errorf("issuer %q must not contain userinfo: it would appear in the iss claim of every token", raw))
	}
	return errs
}

func validateListen(listen string) []error {
	if listen == "" {
		return []error{errors.New("listen is required")}
	}
	if _, _, err := net.SplitHostPort(listen); err != nil {
		return []error{fmt.Errorf("listen %q is not a valid host:port: %w", listen, err)}
	}
	return nil
}

func validateRuntime(cfg Config) []error {
	var errs []error

	if cfg.SigningKey == "" {
		// Only the path is required. The file is generated on first start if
		// it does not exist, so its presence is not a config error.
		errs = append(errs, errors.New("signingKey is required"))
	}

	for _, ttl := range []struct {
		name string
		d    time.Duration
	}{
		{"accessTokenTtl", cfg.AccessTokenTTL},
		{"idTokenTtl", cfg.IDTokenTTL},
		{"codeTtl", cfg.CodeTTL},
	} {
		if ttl.d <= 0 {
			errs = append(errs, fmt.Errorf("%s must be greater than zero, got %v", ttl.name, ttl.d))
		}
	}

	if cfg.CodeTTL > maxCodeTTL {
		errs = append(errs, fmt.Errorf("codeTtl %v exceeds the %v maximum recommended by RFC 6749 §4.1.2", cfg.CodeTTL, maxCodeTTL))
	}
	if cfg.RefreshTokenTTL < 0 {
		errs = append(errs, fmt.Errorf("refreshTokenTtl must not be negative, got %v", cfg.RefreshTokenTTL))
	}
	if cfg.SessionTTL < 0 {
		errs = append(errs, fmt.Errorf("sessionTtl must not be negative, got %v", cfg.SessionTTL))
	}
	if cfg.LoginRateLimit.MaxFailures < 0 {
		errs = append(errs, fmt.Errorf("loginRateLimit.maxFailures must not be negative, got %d", cfg.LoginRateLimit.MaxFailures))
	}
	if cfg.LoginRateLimit.LockoutDuration < 0 {
		errs = append(errs, fmt.Errorf("loginRateLimit.lockoutDuration must not be negative, got %v", cfg.LoginRateLimit.LockoutDuration))
	}
	if cfg.LoginRateLimit.IPRequestsPerMinute < 0 {
		errs = append(errs, fmt.Errorf("loginRateLimit.ipRequestsPerMinute must not be negative, got %d", cfg.LoginRateLimit.IPRequestsPerMinute))
	}
	return errs
}

func validateStorage(s StorageConfig) []error {
	switch s.Driver {
	case "", "memory":
		return nil
	case "sqlite", "postgres":
		if s.DSN == "" {
			return []error{fmt.Errorf("storage.dsn is required when storage.driver is %q", s.Driver)}
		}
		return nil
	default:
		return []error{fmt.Errorf("storage.driver %q must be one of memory, sqlite, postgres", s.Driver)}
	}
}

func validateTenantMappings(rules []TenantMapping) []error {
	var errs []error
	for i, r := range rules {
		if r.Claim == "" || r.Value == "" || r.Tenant == "" {
			errs = append(errs, fmt.Errorf("tenantMappings[%d]: claim, value, and tenant are all required", i))
		}
	}
	return errs
}

func validateClients(clients []Client) []error {
	if len(clients) == 0 {
		return []error{errors.New("at least one client is required")}
	}

	var errs []error
	seen := map[string]int{}

	for i, c := range clients {
		where := fmt.Sprintf("clients[%d]", i)
		if c.ID != "" {
			where = fmt.Sprintf("clients[%d] %q", i, c.ID)
		}

		switch prev, dup := seen[c.ID]; {
		case c.ID == "":
			errs = append(errs, fmt.Errorf("%s: id is required", where))
		case dup:
			errs = append(errs, fmt.Errorf("%s: duplicate id, already used by clients[%d]", where, prev))
		default:
			seen[c.ID] = i
		}

		if c.Audience == "" {
			errs = append(errs, fmt.Errorf("%s: audience is required; Camunda rejects tokens whose aud does not match the configured value", where))
		}

		errs = append(errs, validateGrantTypes(where, c)...)
		errs = append(errs, validateScopes(where, c)...)
		errs = append(errs, validateRedirectURIs(where, c)...)
		errs = append(errs, validateURIList(where, "postLogoutRedirectUris", c.PostLogoutRedirectURIs)...)
	}
	return errs
}

func validateGrantTypes(where string, c Client) []error {
	if len(c.GrantTypes) == 0 {
		return []error{fmt.Errorf("%s: grantTypes must not be empty", where)}
	}

	var errs []error
	seen := map[string]bool{}

	for _, g := range c.GrantTypes {
		switch g {
		case GrantAuthorizationCode, GrantRefreshToken, GrantClientCredentials:
		default:
			errs = append(errs, fmt.Errorf("%s: unknown grant type %q", where, g))
		}
		if seen[g] {
			errs = append(errs, fmt.Errorf("%s: duplicate grant type %q", where, g))
		}
		seen[g] = true
	}

	if seen[GrantRefreshToken] && !seen[GrantAuthorizationCode] {
		errs = append(errs, fmt.Errorf("%s: refresh_token requires authorization_code; the client_credentials grant does not issue refresh tokens (RFC 6749 §4.4.3)", where))
	}
	if c.SecretFile == "" && seen[GrantClientCredentials] {
		errs = append(errs, fmt.Errorf("%s: public client (no secretFile) cannot use client_credentials, having no secret to authenticate with", where))
	}
	return errs
}

func validateScopes(where string, c Client) []error {
	if len(c.Scopes) == 0 {
		return []error{fmt.Errorf("%s: scopes must not be empty", where)}
	}

	var errs []error
	seen := map[string]bool{}
	for _, s := range c.Scopes {
		if seen[s] {
			errs = append(errs, fmt.Errorf("%s: duplicate scope %q", where, s))
		}
		seen[s] = true
	}

	if slices.Contains(c.GrantTypes, GrantAuthorizationCode) && !seen[scopeOpenID] {
		errs = append(errs, fmt.Errorf("%s: scopes must include %q when authorization_code is enabled", where, scopeOpenID))
	}
	return errs
}

func validateRedirectURIs(where string, c Client) []error {
	if len(c.RedirectURIs) == 0 {
		if slices.Contains(c.GrantTypes, GrantAuthorizationCode) {
			return []error{fmt.Errorf("%s: at least one redirectUri is required when authorization_code is enabled", where)}
		}
		// A client_credentials-only client never sees a browser.
		return nil
	}
	return validateURIList(where, "redirectUris", c.RedirectURIs)
}

func validateURIList(where, field string, uris []string) []error {
	var errs []error
	seen := map[string]bool{}

	for j, raw := range uris {
		at := fmt.Sprintf("%s: %s[%d]", where, field, j)

		if seen[raw] {
			errs = append(errs, fmt.Errorf("%s: duplicate %q", at, raw))
		}
		seen[raw] = true

		u, err := url.Parse(raw)
		if err != nil {
			errs = append(errs, fmt.Errorf("%s: %q is not a valid URL: %w", at, raw, err))
			continue
		}
		if !u.IsAbs() || u.Host == "" {
			errs = append(errs, fmt.Errorf("%s: %q must be an absolute URI with a host (RFC 6749 §3.1.2)", at, raw))
		}
		if u.Fragment != "" || strings.Contains(raw, "#") {
			errs = append(errs, fmt.Errorf("%s: %q must not contain a fragment (RFC 6749 §3.1.2)", at, raw))
		}
	}
	return errs
}

func validateUsers(users []User) []error {
	if len(users) == 0 {
		return []error{errors.New("at least one user is required")}
	}

	var errs []error
	seenSub := map[string]int{}
	seenUsername := map[string]int{}

	for i, u := range users {
		where := fmt.Sprintf("users[%d]", i)
		if u.PreferredUsername != "" {
			where = fmt.Sprintf("users[%d] %q", i, u.PreferredUsername)
		}

		switch prev, dup := seenSub[u.Sub]; {
		case u.Sub == "":
			errs = append(errs, fmt.Errorf("%s: sub is required", where))
		case dup:
			errs = append(errs, fmt.Errorf("%s: duplicate sub, already used by users[%d]", where, prev))
		default:
			seenSub[u.Sub] = i
		}

		switch prev, dup := seenUsername[u.PreferredUsername]; {
		case u.PreferredUsername == "":
			errs = append(errs, fmt.Errorf("%s: preferredUsername is required", where))
		case dup:
			errs = append(errs, fmt.Errorf("%s: duplicate preferredUsername, already used by users[%d]; Camunda maps roles by this claim, so a collision is an authorization bug", where, prev))
		default:
			seenUsername[u.PreferredUsername] = i
		}

		switch {
		case u.PasswordHash == "":
			errs = append(errs, fmt.Errorf("%s: passwordHash is required", where))
		case !isBcryptHash(u.PasswordHash):
			errs = append(errs, fmt.Errorf("%s: passwordHash does not look like a bcrypt hash; want a $2a$, $2b$ or $2y$ prefix", where))
		}

		for k := range u.Claims {
			if isReservedClaim(k) {
				errs = append(errs, fmt.Errorf("%s: custom claim %q conflicts with a reserved JWT claim", where, k))
			}
		}
	}
	return errs
}

func isReservedClaim(k string) bool {
	switch k {
	case "iss", "sub", "aud", "exp", "iat", "jti", "nonce", "auth_time", "client_id", "scope":
		return true
	}
	return false
}

func isBcryptHash(h string) bool {
	for _, prefix := range []string{"$2a$", "$2b$", "$2y$"} {
		if strings.HasPrefix(h, prefix) {
			return true
		}
	}
	return false
}
