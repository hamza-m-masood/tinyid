package config

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"go.yaml.in/yaml/v4"
)

type Client struct {
	ID         string `yaml:"id"`
	SecretFile string `yaml:"secretFile"`
	// Secret is resolved by Load from SecretFile and is never read from YAML.
	// The "-" tag means a `secret:` key in the config file is a hard error
	// under strict decoding rather than a silent second input path.
	Secret                 string   `yaml:"-"`
	Audience               string   `yaml:"audience"`
	Audiences              []string `yaml:"audiences"`
	RedirectURIs           []string `yaml:"redirectUris"`
	PostLogoutRedirectURIs []string `yaml:"postLogoutRedirectUris"`
	GrantTypes             []string `yaml:"grantTypes"`
	Scopes                 []string `yaml:"scopes"`
}

func (c Client) IsPublic() bool { return c.SecretFile == "" && c.Secret == "" }

func (c Client) AllowedAudiences() []string {
	out := []string{c.Audience}
	for _, a := range c.Audiences {
		if a != "" && a != c.Audience {
			out = append(out, a)
		}
	}
	return out
}

type User struct {
	Sub               string         `yaml:"sub"`
	PreferredUsername string         `yaml:"preferredUsername"`
	Email             string         `yaml:"email"`
	Name              string         `yaml:"name"`
	PasswordHash      string         `yaml:"passwordHash"`
	Groups            []string       `yaml:"groups"`
	Claims            map[string]any `yaml:"claims"`
}

type StorageConfig struct {
	Driver string `yaml:"driver"` // "memory" (default), "sqlite", or "postgres"
	DSN    string `yaml:"dsn"`
}

type TenantMapping struct {
	Claim  string `yaml:"claim"`
	Value  string `yaml:"value"`
	Tenant string `yaml:"tenant"`
}

type LoginRateLimitConfig struct {
	MaxFailures         int           `yaml:"maxFailures"`
	LockoutDuration     time.Duration `yaml:"lockoutDuration"`
	IPRequestsPerMinute int           `yaml:"ipRequestsPerMinute"`
}

type Config struct {
	ConfigDir          string               `yaml:"-"`
	Issuer             string               `yaml:"issuer"`
	Listen             string               `yaml:"listen"`
	SigningKey         string               `yaml:"signingKey"`
	VerificationKeys   []string             `yaml:"verificationKeys"`
	AccessTokenTTL     time.Duration        `yaml:"accessTokenTtl"`
	IDTokenTTL         time.Duration        `yaml:"idTokenTtl"`
	CodeTTL            time.Duration        `yaml:"codeTtl"`
	RefreshTokenTTL    time.Duration        `yaml:"refreshTokenTtl"`
	SessionTTL         time.Duration        `yaml:"sessionTtl"`
	Storage            StorageConfig        `yaml:"storage"`
	CORSAllowedOrigins []string             `yaml:"corsAllowedOrigins"`
	TenantMappings     []TenantMapping      `yaml:"tenantMappings"`
	LoginRateLimit     LoginRateLimitConfig `yaml:"loginRateLimit"`
	Clients            []Client             `yaml:"clients"`
	Users              []User               `yaml:"users"`
}

// ResolvePath resolves a relative path against the config file's directory.
func (c *Config) ResolvePath(p string) string {
	if p == "" || filepath.IsAbs(p) || c.ConfigDir == "" {
		return p
	}
	return filepath.Join(c.ConfigDir, p)
}

func (c *Config) EffectiveRefreshTokenTTL() time.Duration {
	if c.RefreshTokenTTL > 0 {
		return c.RefreshTokenTTL
	}
	return 24 * time.Hour
}

func (c *Config) EffectiveSessionTTL() time.Duration {
	if c.SessionTTL > 0 {
		return c.SessionTTL
	}
	return 8 * time.Hour
}

// Load reads and decodes the configuration file at path.
//
// Decoding is strict: any key not present in the structs above is an error,
// which is what turns a typo like `lissten:` into a startup failure instead
// of a silently ignored line.
//
// Load deliberately takes a path rather than choosing one. A relative path
// baked in here would resolve against the process working directory, which
// differs between `go run ./cmd/tinyid` (repo root) and `go test` (package
// directory). The caller decides.
func Load(path string) (*Config, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()

	var cfg Config
	dec := yaml.NewDecoder(f)
	dec.KnownFields(true)
	if err := dec.Decode(&cfg); err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	err = validate(cfg)
	if err != nil {
		return nil, err
	}

	// Secrets are read after validation so that validate stays a pure
	// function of the decoded data: no disk, no ordering surprises.
	cfg.ConfigDir = filepath.Dir(path)
	if err := resolveSecrets(&cfg, cfg.ConfigDir); err != nil {
		return nil, err
	}

	return &cfg, nil
}

// resolveSecrets reads each confidential client's secretFile into Secret.
//
// A relative secretFile is resolved against the directory containing the
// config file, not the process working directory. That way a config file and
// the secrets it points at travel together and load identically from any cwd,
// which is what makes `go run ./cmd/tinyid` and `go test ./internal/config`
// agree about the same example file.
func resolveSecrets(cfg *Config, baseDir string) error {
	var errs []error

	for i := range cfg.Clients {
		c := &cfg.Clients[i]
		if c.SecretFile == "" {
			continue // public client: nothing to read
		}

		path := c.SecretFile
		if !filepath.IsAbs(path) {
			path = filepath.Join(baseDir, path)
		}

		raw, err := os.ReadFile(path)
		if err != nil {
			errs = append(errs, fmt.Errorf("clients[%d] %q: secretFile: %w", i, c.ID, err))
			continue
		}

		// Trailing newlines are the norm, not the exception: `echo x > file`
		// adds one, and so do several ways of authoring a Kubernetes Secret.
		// An untrimmed secret fails client authentication as a wrong password,
		// which sends you looking in entirely the wrong place.
		secret := strings.TrimSpace(string(raw))
		if secret == "" {
			errs = append(errs, fmt.Errorf("clients[%d] %q: secretFile %s is empty", i, c.ID, path))
			continue
		}

		c.Secret = secret
	}

	return errors.Join(errs...)
}
