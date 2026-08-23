package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// exampleConfig is the checked-in example file. The relative path is
// deliberate here: `go test` runs with the package directory as its working
// directory, and this test exists to guard that the example we ship stays
// loadable. That is the one legitimate use of a relative path — inside Load
// it would be a bug.
const exampleConfig = "../../config.example.yaml"

func client(t *testing.T, cfg *Config, id string) Client {
	t.Helper()
	for _, c := range cfg.Clients {
		if c.ID == id {
			return c
		}
	}
	t.Fatalf("no client with id %q", id)
	return Client{}
}

// TestLoadExample is the regression guard on config.example.yaml: if a key is
// renamed in the struct tags but not in the example (or vice versa), strict
// decoding fails here rather than at runtime.
func TestLoadExample(t *testing.T) {
	cfg, err := Load(exampleConfig)
	if err != nil {
		t.Fatalf("Load(%q): %v", exampleConfig, err)
	}

	if got, want := cfg.Issuer, "http://localhost:8080"; got != want {
		t.Errorf("Issuer = %q, want %q", got, want)
	}
	if got, want := cfg.Listen, ":8080"; got != want {
		t.Errorf("Listen = %q, want %q", got, want)
	}
	if got, want := cfg.SigningKey, "./dev-key.pem"; got != want {
		t.Errorf("SigningKey = %q, want %q", got, want)
	}
	if got, want := len(cfg.Clients), 2; got != want {
		t.Fatalf("len(Clients) = %d, want %d", got, want)
	}
	if got, want := len(cfg.Users), 1; got != want {
		t.Fatalf("len(Users) = %d, want %d", got, want)
	}

	orch := client(t, cfg, "orchestration")
	if got, want := orch.Audience, "orchestration"; got != want {
		t.Errorf("orchestration.Audience = %q, want %q", got, want)
	}
	if got, want := orch.SecretFile, "./dev-orchestration-secret"; got != want {
		t.Errorf("orchestration.SecretFile = %q, want %q", got, want)
	}
	if got, want := orch.RedirectURIs, []string{"http://localhost:8080/sso-callback"}; len(got) != 1 || got[0] != want[0] {
		t.Errorf("orchestration.RedirectURIs = %v, want %v", got, want)
	}

	// console is the public client: no secret of any kind.
	console := client(t, cfg, "console")
	if console.SecretFile != "" {
		t.Errorf("console.SecretFile = %q, want empty (public client)", console.SecretFile)
	}
	if console.Secret != "" {
		t.Errorf("console.Secret = %q, want empty (public client)", console.Secret)
	}

	if got, want := cfg.Users[0].PreferredUsername, "admin"; got != want {
		t.Errorf("Users[0].PreferredUsername = %q, want %q", got, want)
	}
	if !strings.HasPrefix(cfg.Users[0].PasswordHash, "$2a$") {
		t.Errorf("Users[0].PasswordHash = %q, want a bcrypt hash", cfg.Users[0].PasswordHash)
	}
}

// TestLoadDurations pins the duration decoding we rely on: plain
// time.Duration fields parsing Go duration strings with no custom type.
func TestLoadDurations(t *testing.T) {
	cfg, err := Load("testdata/valid.yaml")
	if err != nil {
		t.Fatalf("Load: %v", err)
	}

	for _, tc := range []struct {
		name string
		got  time.Duration
		want time.Duration
	}{
		{"accessTokenTtl", cfg.AccessTokenTTL, 5 * time.Minute},
		{"idTokenTtl", cfg.IDTokenTTL, 5 * time.Minute},
		{"codeTtl", cfg.CodeTTL, 30 * time.Second},
	} {
		if tc.got != tc.want {
			t.Errorf("%s = %v, want %v", tc.name, tc.got, tc.want)
		}
	}
}

// TestLoadRejects covers the failure modes Load itself is responsible for.
// Semantic rules (duplicate ids, missing audience, openid scope, ...) belong
// in validate.go and get their own table once it exists.
func TestLoadRejects(t *testing.T) {
	tests := []struct {
		name string
		path string
		// wantErr is a substring of the expected message. Empty means "any
		// error is fine, we only care that it failed".
		wantErr string
	}{
		{
			name:    "unknown top-level field",
			path:    "testdata/unknown-field.yaml",
			wantErr: "field lissten not found",
		},
		{
			name: "inline secret key is rejected",
			path: "testdata/stray-secret.yaml",
			// Secret is tagged yaml:"-", so under strict decoding a `secret:`
			// key cannot quietly reopen a second input path for the secret.
			wantErr: "field secret not found",
		},
		{
			name:    "malformed yaml",
			path:    "testdata/malformed.yaml",
			wantErr: "",
		},
		{
			name: "unparseable duration",
			path: "testdata/bad-duration.yaml",
			// yaml/v4 replaces time.ParseDuration's message ("unknown unit
			// \"minutes\"") with its own, so the underlying reason is lost.
			// Worth a custom Duration type later if config errors need to be
			// self-explanatory to whoever is editing the ConfigMap.
			wantErr: "into time.Duration",
		},
		{
			name:    "missing file",
			path:    "testdata/does-not-exist.yaml",
			wantErr: "no such file",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			cfg, err := Load(tc.path)
			if err == nil {
				t.Fatalf("Load(%q) = %+v, want error", tc.path, cfg)
			}
			if cfg != nil {
				t.Errorf("Load returned a non-nil Config alongside an error: %+v", cfg)
			}
			if tc.wantErr != "" && !strings.Contains(err.Error(), tc.wantErr) {
				t.Errorf("error = %q, want it to contain %q", err, tc.wantErr)
			}
		})
	}
}

// TestLoadResolvesSecrets covers the I/O half of Load: reading secretFile into
// Secret, trimming it, and leaving public clients alone.
func TestLoadResolvesSecrets(t *testing.T) {
	cfg, err := Load("testdata/valid.yaml")
	if err != nil {
		t.Fatalf("Load: %v", err)
	}

	c1 := client(t, cfg, "c1")
	// testdata/c1-secret deliberately ends in a newline, as `echo x > file`
	// and several Kubernetes Secret authoring paths produce.
	if got, want := c1.Secret, "c1-secret-value"; got != want {
		t.Errorf("c1.Secret = %q, want %q (trailing newline must be trimmed)", got, want)
	}

	// c2 is public: no secretFile, so Secret stays empty rather than becoming
	// the contents of some default path.
	c2 := client(t, cfg, "c2")
	if c2.SecretFile != "" {
		t.Errorf("c2.SecretFile = %q, want empty", c2.SecretFile)
	}
	if c2.Secret != "" {
		t.Errorf("c2.Secret = %q, want empty for a public client", c2.Secret)
	}
}

// A secretFile that cannot be read, or that is effectively blank, must fail
// loudly. An empty secret would otherwise match an empty submitted secret.
func TestLoadRejectsBadSecretFiles(t *testing.T) {
	tests := []struct {
		name     string
		contents *string // nil means "do not create the file"
		wantErr  string
	}{
		{"missing file", nil, "no such file"},
		{"empty file", ptr(""), "is empty"},
		{"whitespace only", ptr("   \n\t\n"), "is empty"},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()

			// A config whose secretFile is relative, to also exercise
			// resolution against the config file's own directory.
			if tc.contents != nil {
				if err := os.WriteFile(filepath.Join(dir, "sec"), []byte(*tc.contents), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			body, err := os.ReadFile("testdata/valid.yaml")
			if err != nil {
				t.Fatal(err)
			}
			body = []byte(strings.Replace(string(body), "./c1-secret", "./sec", 1))

			cfgPath := filepath.Join(dir, "config.yaml")
			if err := os.WriteFile(cfgPath, body, 0o600); err != nil {
				t.Fatal(err)
			}

			cfg, err := Load(cfgPath)
			if err == nil {
				t.Fatalf("Load = %+v, want an error containing %q", cfg, tc.wantErr)
			}
			if !strings.Contains(err.Error(), tc.wantErr) {
				t.Errorf("error = %q, want it to contain %q", err, tc.wantErr)
			}
		})
	}
}

func ptr(s string) *string { return &s }
