package storage

import (
	"context"
	"errors"
	"path/filepath"
	"testing"
	"time"
)

func TestStores(t *testing.T) {
	stores := []struct {
		name string
		open func(t *testing.T) Store
	}{
		{"memory", func(t *testing.T) Store { return NewMemory() }},
		{"sqlite", func(t *testing.T) Store {
			s, err := NewSQL("sqlite", filepath.Join(t.TempDir(), "tinyid.db"))
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = s.Close() })
			return s
		}},
	}

	for _, tc := range stores {
		t.Run(tc.name, func(t *testing.T) {
			runStoreSuite(t, tc.open(t))
		})
	}
}

func runStoreSuite(t *testing.T, s Store) {
	ctx := context.Background()
	now := time.Now().UTC().Truncate(time.Second)

	if err := s.Ping(ctx); err != nil {
		t.Fatalf("Ping: %v", err)
	}

	// Auth codes: single-use and expiry.
	ac := AuthCode{
		Code: "code-1", ClientID: "c1", RedirectURI: "http://cb", Sub: "u1",
		Scope: "openid", Nonce: "n1", CodeChallenge: "ch", CodeChallengeMethod: "S256",
		AuthTime: now, ExpiresAt: now.Add(time.Minute),
	}
	if err := s.SaveAuthCode(ctx, ac); err != nil {
		t.Fatalf("SaveAuthCode: %v", err)
	}
	got, err := s.ConsumeAuthCode(ctx, "code-1")
	if err != nil || got.Sub != "u1" || got.Nonce != "n1" {
		t.Fatalf("ConsumeAuthCode = (%+v, %v)", got, err)
	}
	if _, err := s.ConsumeAuthCode(ctx, "code-1"); !errors.Is(err, ErrAlreadyUsed) {
		t.Errorf("second ConsumeAuthCode err = %v, want ErrAlreadyUsed", err)
	}
	if err := s.SaveAuthCode(ctx, AuthCode{Code: "expired", ExpiresAt: now.Add(-time.Second), AuthTime: now}); err != nil {
		t.Fatal(err)
	}
	if _, err := s.ConsumeAuthCode(ctx, "expired"); !errors.Is(err, ErrExpired) {
		t.Errorf("expired ConsumeAuthCode err = %v, want ErrExpired", err)
	}

	// Sessions.
	if err := s.SaveSession(ctx, Session{ID: "s1", Sub: "u1", AuthTime: now, ExpiresAt: now.Add(time.Hour)}); err != nil {
		t.Fatal(err)
	}
	if sess, err := s.GetSession(ctx, "s1"); err != nil || sess.Sub != "u1" {
		t.Fatalf("GetSession = (%+v, %v)", sess, err)
	}
	if err := s.DeleteSession(ctx, "s1"); err != nil {
		t.Fatal(err)
	}
	if _, err := s.GetSession(ctx, "s1"); !errors.Is(err, ErrNotFound) {
		t.Errorf("GetSession after delete = %v, want ErrNotFound", err)
	}

	// Refresh token rotation and replay detection revoking whole family.
	h1, h2, h3 := HashToken("rt-1"), HashToken("rt-2"), HashToken("rt-3")
	if err := s.SaveRefreshToken(ctx, RefreshToken{
		TokenHash: h1, FamilyID: "fam-1", ClientID: "c1", Sub: "u1",
		Scope: "openid offline_access", AuthTime: now, ExpiresAt: now.Add(time.Hour),
	}); err != nil {
		t.Fatal(err)
	}
	next, err := s.RotateRefreshToken(ctx, h1, "c1", h2, now.Add(time.Hour), func(g string) (string, error) { return g, nil })
	if err != nil || next.TokenHash != h2 || next.FamilyID != "fam-1" {
		t.Fatalf("RotateRefreshToken = (%+v, %v)", next, err)
	}
	// Replaying h1 must fail with ErrRefreshReplay AND revoke h2.
	if _, err := s.RotateRefreshToken(ctx, h1, "c1", h3, now.Add(time.Hour), func(g string) (string, error) { return g, nil }); !errors.Is(err, ErrRefreshReplay) {
		t.Fatalf("replay err = %v, want ErrRefreshReplay", err)
	}
	if _, err := s.RotateRefreshToken(ctx, h2, "c1", h3, now.Add(time.Hour), func(g string) (string, error) { return g, nil }); !errors.Is(err, ErrRevoked) {
		t.Fatalf("family descendant err = %v, want ErrRevoked", err)
	}

	// Revoked JTIs.
	if err := s.RevokeJTI(ctx, "jti-1", now.Add(time.Minute)); err != nil {
		t.Fatal(err)
	}
	if ok, err := s.IsJTIRevoked(ctx, "jti-1"); err != nil || !ok {
		t.Errorf("IsJTIRevoked = (%v, %v), want (true, nil)", ok, err)
	}
}

func TestPostgresRebind(t *testing.T) {
	s := &SQLStore{driver: "postgres"}
	got := s.q("SELECT * FROM t WHERE a = ? AND b = ?")
	want := "SELECT * FROM t WHERE a = $1 AND b = $2"
	if got != want {
		t.Errorf("rebind = %q, want %q", got, want)
	}
}
