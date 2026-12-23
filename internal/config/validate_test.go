package config

import (
	"strings"
	"testing"
	"time"
)

// validConfig returns a config that passes every rule. Each test case below
// mutates exactly one thing, so a failure names precisely which rule fired.
// This beats a directory of near-identical YAML fixtures: the diff between
// "valid" and "broken" is visible in the test, not buried in a file.
func validConfig() Config {
	return Config{
		Issuer:         "https://goidc.example.com",
		Listen:         ":8080",
		SigningKey:     "./key.pem",
		AccessTokenTTL: 15 * time.Minute,
		IDTokenTTL:     15 * time.Minute,
		CodeTTL:        time.Minute,
		Clients: []Client{{
			ID:           "orchestration",
			SecretFile:   "./secret",
			Audience:     "orchestration",
			RedirectURIs: []string{"https://camunda.example.com/sso-callback"},
			GrantTypes:   []string{GrantAuthorizationCode, GrantRefreshToken},
			Scopes:       []string{scopeOpenID, "profile"},
		}},
		Users: []User{{
			Sub:               "11111111-1111-1111-1111-111111111111",
			PreferredUsername: "admin",
			Email:             "admin@example.com",
			Name:              "Admin User",
			PasswordHash:      "$2a$10$xT.lgf0egiBpaBOMQEhvp.83ZmFeu5lw0jj36k5Zeec841tUyvGEW",
		}},
	}
}

func TestValidateAcceptsValidConfig(t *testing.T) {
	if err := validate(validConfig()); err != nil {
		t.Fatalf("validate(validConfig()) = %v, want nil", err)
	}
}

// A client_credentials-only client is legitimately browserless, so the
// redirectUri requirement must not apply to it.
func TestValidateAcceptsClientCredentialsWithoutRedirectURI(t *testing.T) {
	cfg := validConfig()
	cfg.Clients[0].GrantTypes = []string{GrantClientCredentials}
	cfg.Clients[0].RedirectURIs = nil
	cfg.Clients[0].Scopes = []string{"profile"} // openid not required without the code grant

	if err := validate(cfg); err != nil {
		t.Fatalf("client_credentials-only client rejected: %v", err)
	}
}

func TestValidateRejects(t *testing.T) {
	tests := []struct {
		name    string
		mutate  func(*Config)
		wantErr string
	}{
		// Issuer
		{"missing issuer", func(c *Config) { c.Issuer = "" }, "issuer is required"},
		{"issuer trailing slash", func(c *Config) { c.Issuer = "https://x.example.com/" }, "trailing slash"},
		{"issuer bad scheme", func(c *Config) { c.Issuer = "ftp://x.example.com" }, "scheme http or https"},
		{"issuer no host", func(c *Config) { c.Issuer = "localhost:8080" }, "scheme http or https"},
		{"issuer with query", func(c *Config) { c.Issuer = "https://x.example.com?a=b" }, "query string"},
		{"issuer with fragment", func(c *Config) { c.Issuer = "https://x.example.com#f" }, "fragment"},
		{"issuer with userinfo", func(c *Config) { c.Issuer = "https://u:p@x.example.com" }, "userinfo"},

		// Listen
		{"missing listen", func(c *Config) { c.Listen = "" }, "listen is required"},
		{"listen without port", func(c *Config) { c.Listen = "8080" }, "not a valid host:port"},

		// Runtime
		{"missing signing key", func(c *Config) { c.SigningKey = "" }, "signingKey is required"},
		{"zero access token ttl", func(c *Config) { c.AccessTokenTTL = 0 }, "accessTokenTtl must be greater than zero"},
		{"negative id token ttl", func(c *Config) { c.IDTokenTTL = -time.Second }, "idTokenTtl must be greater than zero"},
		{"code ttl too long", func(c *Config) { c.CodeTTL = time.Hour }, "RFC 6749"},

		// Clients
		{"no clients", func(c *Config) { c.Clients = nil }, "at least one client is required"},
		{"client missing id", func(c *Config) { c.Clients[0].ID = "" }, "id is required"},
		{"duplicate client id", func(c *Config) { c.Clients = append(c.Clients, c.Clients[0]) }, "duplicate id"},
		{"client missing audience", func(c *Config) { c.Clients[0].Audience = "" }, "audience is required"},
		{"empty grant types", func(c *Config) { c.Clients[0].GrantTypes = nil }, "grantTypes must not be empty"},
		{"unknown grant type", func(c *Config) { c.Clients[0].GrantTypes = []string{"implicit"} }, `unknown grant type "implicit"`},
		{"duplicate grant type", func(c *Config) {
			c.Clients[0].GrantTypes = []string{GrantAuthorizationCode, GrantAuthorizationCode}
		}, "duplicate grant type"},
		{"refresh without code", func(c *Config) {
			c.Clients[0].GrantTypes = []string{GrantRefreshToken}
		}, "refresh_token requires authorization_code"},
		{"public client with client_credentials", func(c *Config) {
			c.Clients[0].SecretFile = ""
			c.Clients[0].GrantTypes = []string{GrantClientCredentials}
		}, "public client"},
		{"empty scopes", func(c *Config) { c.Clients[0].Scopes = nil }, "scopes must not be empty"},
		{"duplicate scope", func(c *Config) {
			c.Clients[0].Scopes = []string{scopeOpenID, scopeOpenID}
		}, "duplicate scope"},
		{"code grant without openid", func(c *Config) {
			c.Clients[0].Scopes = []string{"profile"}
		}, `must include "openid"`},
		{"no redirect uri with code grant", func(c *Config) {
			c.Clients[0].RedirectURIs = nil
		}, "at least one redirectUri is required"},
		{"relative redirect uri", func(c *Config) {
			c.Clients[0].RedirectURIs = []string{"/sso-callback"}
		}, "must be an absolute URI"},
		{"redirect uri with fragment", func(c *Config) {
			c.Clients[0].RedirectURIs = []string{"https://x.example.com/cb#frag"}
		}, "must not contain a fragment"},
		{"duplicate redirect uri", func(c *Config) {
			u := c.Clients[0].RedirectURIs[0]
			c.Clients[0].RedirectURIs = []string{u, u}
		}, "duplicate"},

		// Users
		{"no users", func(c *Config) { c.Users = nil }, "at least one user is required"},
		{"user missing sub", func(c *Config) { c.Users[0].Sub = "" }, "sub is required"},
		{"duplicate sub", func(c *Config) { c.Users = append(c.Users, c.Users[0]) }, "duplicate sub"},
		{"user missing username", func(c *Config) { c.Users[0].PreferredUsername = "" }, "preferredUsername is required"},
		{"duplicate username", func(c *Config) {
			u := c.Users[0]
			u.Sub = "22222222-2222-2222-2222-222222222222"
			c.Users = append(c.Users, u)
		}, "duplicate preferredUsername"},
		{"missing password hash", func(c *Config) { c.Users[0].PasswordHash = "" }, "passwordHash is required"},
		{"plaintext password", func(c *Config) { c.Users[0].PasswordHash = "hunter2" }, "does not look like a bcrypt hash"},
		{"reserved custom claim", func(c *Config) { c.Users[0].Claims = map[string]any{"iss": "evil"} }, "reserved JWT claim"},

		// Storage, logout URIs, tenant mappings, negative TTLs
		{"unknown storage driver", func(c *Config) { c.Storage.Driver = "mysql" }, "storage.driver"},
		{"sqlite without dsn", func(c *Config) { c.Storage.Driver = "sqlite" }, "storage.dsn is required"},
		{"incomplete tenant mapping", func(c *Config) { c.TenantMappings = []TenantMapping{{Claim: "groups"}} }, "claim, value, and tenant"},
		{"negative refresh ttl", func(c *Config) { c.RefreshTokenTTL = -time.Minute }, "refreshTokenTtl"},
		{"relative post logout uri", func(c *Config) { c.Clients[0].PostLogoutRedirectURIs = []string{"/bye"} }, "postLogoutRedirectUris"},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			cfg := validConfig()
			tc.mutate(&cfg)

			err := validate(cfg)
			if err == nil {
				t.Fatalf("validate() = nil, want an error containing %q", tc.wantErr)
			}
			if !strings.Contains(err.Error(), tc.wantErr) {
				t.Errorf("error = %q\nwant it to contain %q", err, tc.wantErr)
			}
		})
	}
}

// validate must report every problem at once, not stop at the first one.
func TestValidateReportsAllErrors(t *testing.T) {
	cfg := validConfig()
	cfg.Issuer = ""
	cfg.Listen = ""
	cfg.SigningKey = ""
	cfg.Clients[0].Audience = ""
	cfg.Users[0].PasswordHash = "hunter2"

	err := validate(cfg)
	if err == nil {
		t.Fatal("validate() = nil, want errors")
	}

	for _, want := range []string{
		"issuer is required",
		"listen is required",
		"signingKey is required",
		"audience is required",
		"bcrypt",
	} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("joined error missing %q; got:\n%s", want, err)
		}
	}

	if got := strings.Count(err.Error(), "\n") + 1; got != 5 {
		t.Errorf("got %d joined errors, want 5:\n%s", got, err)
	}
}
