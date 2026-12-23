package keys

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

func TestLoadGeneratesPersistsAndStableKID(t *testing.T) {
	path := filepath.Join(t.TempDir(), "sub", "key.pem")

	ks1, err := Load(path, nil)
	if err != nil {
		t.Fatalf("first Load: %v", err)
	}
	if ks1.ActiveKID() == "" {
		t.Fatal("ActiveKID is empty")
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatalf("key file not persisted: %v", err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Errorf("key permissions = %o, want 0600", info.Mode().Perm())
	}

	ks2, err := Load(path, nil)
	if err != nil {
		t.Fatalf("second Load: %v", err)
	}
	if ks1.ActiveKID() != ks2.ActiveKID() {
		t.Errorf("kid changed across reload: %q vs %q", ks1.ActiveKID(), ks2.ActiveKID())
	}

	// JWKS must expose only public material with required fields.
	rawJWKS, err := json.Marshal(ks2.JWKS())
	if err != nil {
		t.Fatal(err)
	}
	var doc struct {
		Keys []map[string]any `json:"keys"`
	}
	if err := json.Unmarshal(rawJWKS, &doc); err != nil {
		t.Fatal(err)
	}
	if len(doc.Keys) != 1 {
		t.Fatalf("len(keys) = %d, want 1", len(doc.Keys))
	}
	k := doc.Keys[0]
	for _, field := range []string{"kty", "kid", "use", "alg", "n", "e"} {
		if k[field] == nil || k[field] == "" {
			t.Errorf("JWK missing %q", field)
		}
	}
	if _, hasPrivate := k["d"]; hasPrivate {
		t.Error("JWKS leaked private exponent d")
	}
}

func TestKeyRotationVerifiesOldAndNewTokens(t *testing.T) {
	dir := t.TempDir()
	oldPath := filepath.Join(dir, "old.pem")
	newPath := filepath.Join(dir, "new.pem")

	oldKS, err := Load(oldPath, nil)
	if err != nil {
		t.Fatal(err)
	}
	oldTok, err := oldKS.SignAccessToken(map[string]any{"sub": "u1"})
	if err != nil {
		t.Fatal(err)
	}

	// Rotate: newPath is active signer, oldPath stays in verificationKeys.
	rotKS, err := Load(newPath, []string{oldPath})
	if err != nil {
		t.Fatal(err)
	}
	if len(rotKS.JWKS().Keys) != 2 {
		t.Fatalf("JWKS keys = %d, want 2", len(rotKS.JWKS().Keys))
	}
	if rotKS.ActiveKID() == oldKS.ActiveKID() {
		t.Fatal("rotated active kid should differ from old kid")
	}

	var claims map[string]any
	if err := rotKS.VerifyJWT(oldTok, &claims); err != nil {
		t.Fatalf("rotated KeySet failed to verify old token: %v", err)
	}
	if claims["sub"] != "u1" {
		t.Errorf("sub = %v, want u1", claims["sub"])
	}

	newTok, err := rotKS.SignIDToken(map[string]any{"sub": "u2"})
	if err != nil {
		t.Fatal(err)
	}
	if err := rotKS.VerifyJWT(newTok, &claims); err != nil {
		t.Fatalf("failed to verify new token: %v", err)
	}
	if err := oldKS.VerifyJWT(newTok, &claims); err == nil {
		t.Error("old KeySet unexpectedly verified token signed by new key")
	}
}
