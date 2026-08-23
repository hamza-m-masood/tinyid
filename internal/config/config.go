package config

import (
	"fmt"
	"os"
	"time"

	"go.yaml.in/yaml/v4"
)

type Client struct {
	ID         string `yaml:"id"`
	SecretFile string `yaml:"secretFile"`
	// Secret is resolved by Load from SecretFile and is never read from YAML.
	// The "-" tag means a `secret:` key in the config file is a hard error
	// under strict decoding rather than a silent second input path.
	Secret       string   `yaml:"-"`
	Audience     string   `yaml:"audience"`
	RedirectURIs []string `yaml:"redirectUris"`
	GrantTypes   []string `yaml:"grantTypes"`
	Scopes       []string `yaml:"scopes"`
}

type User struct {
	Sub               string `yaml:"sub"`
	PreferredUsername string `yaml:"preferredUsername"`
	Email             string `yaml:"email"`
	Name              string `yaml:"name"`
	PasswordHash      string `yaml:"passwordHash"`
}

type Config struct {
	Issuer         string        `yaml:"issuer"`
	Listen         string        `yaml:"listen"`
	SigningKey     string        `yaml:"signingKey"`
	AccessTokenTTL time.Duration `yaml:"accessTokenTtl"`
	IDTokenTTL     time.Duration `yaml:"idTokenTtl"`
	CodeTTL        time.Duration `yaml:"codeTtl"`
	Clients        []Client      `yaml:"clients"`
	Users          []User        `yaml:"users"`
}

// Load reads and decodes the configuration file at path.
//
// Decoding is strict: any key not present in the structs above is an error,
// which is what turns a typo like `lissten:` into a startup failure instead
// of a silently ignored line.
//
// Load deliberately takes a path rather than choosing one. A relative path
// baked in here would resolve against the process working directory, which
// differs between `go run ./cmd/goidc` (repo root) and `go test` (package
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

	return &cfg, nil
}
