package storage

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"

	_ "github.com/lib/pq"
	_ "modernc.org/sqlite"
)

const schema = `
CREATE TABLE IF NOT EXISTS auth_codes (
	code TEXT PRIMARY KEY,
	client_id TEXT NOT NULL,
	redirect_uri TEXT NOT NULL,
	sub TEXT NOT NULL,
	scope TEXT NOT NULL,
	nonce TEXT NOT NULL,
	code_challenge TEXT NOT NULL,
	code_challenge_method TEXT NOT NULL,
	auth_time BIGINT NOT NULL,
	expires_at BIGINT NOT NULL,
	used INTEGER NOT NULL DEFAULT 0
);
CREATE TABLE IF NOT EXISTS sessions (
	id TEXT PRIMARY KEY,
	sub TEXT NOT NULL,
	auth_time BIGINT NOT NULL,
	expires_at BIGINT NOT NULL
);
CREATE TABLE IF NOT EXISTS refresh_tokens (
	token_hash TEXT PRIMARY KEY,
	family_id TEXT NOT NULL,
	client_id TEXT NOT NULL,
	sub TEXT NOT NULL,
	scope TEXT NOT NULL,
	auth_time BIGINT NOT NULL,
	expires_at BIGINT NOT NULL,
	used INTEGER NOT NULL DEFAULT 0,
	revoked INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX IF NOT EXISTS idx_refresh_family ON refresh_tokens(family_id);
CREATE TABLE IF NOT EXISTS revoked_jtis (
	jti TEXT PRIMARY KEY,
	expires_at BIGINT NOT NULL
);`

// SQLStore implements Store on top of SQLite or Postgres via database/sql.
type SQLStore struct {
	db     *sql.DB
	driver string
}

func NewSQL(driver, dsn string) (*SQLStore, error) {
	db, err := sql.Open(driver, dsn)
	if err != nil {
		return nil, fmt.Errorf("open %s: %w", driver, err)
	}
	if driver == "sqlite" {
		// Single writer connection avoids SQLITE_BUSY under concurrent requests
		// and ensures :memory: shares one database across calls.
		db.SetMaxOpenConns(1)
		if _, err := db.Exec("PRAGMA busy_timeout = 5000"); err != nil {
			db.Close()
			return nil, err
		}
		if dsn != ":memory:" {
			_, _ = db.Exec("PRAGMA journal_mode = WAL")
		}
	}
	if err := db.Ping(); err != nil {
		db.Close()
		return nil, fmt.Errorf("ping %s: %w", driver, err)
	}
	for _, stmt := range strings.Split(schema, ";") {
		if q := strings.TrimSpace(stmt); q != "" {
			if _, err := db.Exec(q); err != nil {
				db.Close()
				return nil, fmt.Errorf("init schema: %w", err)
			}
		}
	}
	return &SQLStore{db: db, driver: driver}, nil
}

// q rebinds ? placeholders to $1, $2, ... for Postgres.
func (s *SQLStore) q(query string) string {
	if s.driver != "postgres" {
		return query
	}
	var b strings.Builder
	b.Grow(len(query) + 16)
	n := 1
	for i := 0; i < len(query); i++ {
		if query[i] == '?' {
			b.WriteByte('$')
			b.WriteString(strconv.Itoa(n))
			n++
		} else {
			b.WriteByte(query[i])
		}
	}
	return b.String()
}

func (s *SQLStore) Ping(ctx context.Context) error { return s.db.PingContext(ctx) }
func (s *SQLStore) Close() error                   { return s.db.Close() }

func (s *SQLStore) SaveAuthCode(ctx context.Context, c AuthCode) error {
	_, err := s.db.ExecContext(ctx, s.q(`
		INSERT INTO auth_codes (code, client_id, redirect_uri, sub, scope, nonce, code_challenge, code_challenge_method, auth_time, expires_at, used)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 0)`),
		c.Code, c.ClientID, c.RedirectURI, c.Sub, c.Scope, c.Nonce,
		c.CodeChallenge, c.CodeChallengeMethod, c.AuthTime.Unix(), c.ExpiresAt.UnixNano(),
	)
	return err
}

func (s *SQLStore) ConsumeAuthCode(ctx context.Context, code string) (AuthCode, error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return AuthCode{}, err
	}
	defer tx.Rollback()

	var ac AuthCode
	var authSec, expNano int64
	var used int
	err = tx.QueryRowContext(ctx, s.q(`
		SELECT code, client_id, redirect_uri, sub, scope, nonce, code_challenge, code_challenge_method, auth_time, expires_at, used
		FROM auth_codes WHERE code = ?`), code).Scan(
		&ac.Code, &ac.ClientID, &ac.RedirectURI, &ac.Sub, &ac.Scope, &ac.Nonce,
		&ac.CodeChallenge, &ac.CodeChallengeMethod, &authSec, &expNano, &used,
	)
	if errors.Is(err, sql.ErrNoRows) {
		return AuthCode{}, ErrNotFound
	}
	if err != nil {
		return AuthCode{}, err
	}
	ac.AuthTime = time.Unix(authSec, 0).UTC()
	ac.ExpiresAt = time.Unix(0, expNano).UTC()
	ac.Used = used != 0

	if ac.Used {
		return ac, ErrAlreadyUsed
	}
	if time.Now().After(ac.ExpiresAt) {
		_, _ = tx.ExecContext(ctx, s.q(`DELETE FROM auth_codes WHERE code = ?`), code)
		_ = tx.Commit()
		return AuthCode{}, ErrExpired
	}

	res, err := tx.ExecContext(ctx, s.q(`UPDATE auth_codes SET used = 1 WHERE code = ? AND used = 0`), code)
	if err != nil {
		return AuthCode{}, err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ac, ErrAlreadyUsed
	}
	ac.Used = true
	return ac, tx.Commit()
}

func (s *SQLStore) SaveSession(ctx context.Context, sess Session) error {
	_, err := s.db.ExecContext(ctx, s.q(`
		INSERT INTO sessions (id, sub, auth_time, expires_at) VALUES (?, ?, ?, ?)
		ON CONFLICT (id) DO UPDATE SET sub = excluded.sub, auth_time = excluded.auth_time, expires_at = excluded.expires_at`),
		sess.ID, sess.Sub, sess.AuthTime.Unix(), sess.ExpiresAt.UnixNano(),
	)
	return err
}

func (s *SQLStore) GetSession(ctx context.Context, id string) (Session, error) {
	var sess Session
	var authSec, expNano int64
	err := s.db.QueryRowContext(ctx, s.q(`SELECT id, sub, auth_time, expires_at FROM sessions WHERE id = ?`), id).
		Scan(&sess.ID, &sess.Sub, &authSec, &expNano)
	if errors.Is(err, sql.ErrNoRows) {
		return Session{}, ErrNotFound
	}
	if err != nil {
		return Session{}, err
	}
	sess.AuthTime = time.Unix(authSec, 0).UTC()
	sess.ExpiresAt = time.Unix(0, expNano).UTC()
	if time.Now().After(sess.ExpiresAt) {
		_, _ = s.db.ExecContext(ctx, s.q(`DELETE FROM sessions WHERE id = ?`), id)
		return Session{}, ErrNotFound
	}
	return sess, nil
}

func (s *SQLStore) DeleteSession(ctx context.Context, id string) error {
	_, err := s.db.ExecContext(ctx, s.q(`DELETE FROM sessions WHERE id = ?`), id)
	return err
}

func (s *SQLStore) SaveRefreshToken(ctx context.Context, rt RefreshToken) error {
	_, err := s.db.ExecContext(ctx, s.q(`
		INSERT INTO refresh_tokens (token_hash, family_id, client_id, sub, scope, auth_time, expires_at, used, revoked)
		VALUES (?, ?, ?, ?, ?, ?, ?, 0, 0)`),
		rt.TokenHash, rt.FamilyID, rt.ClientID, rt.Sub, rt.Scope, rt.AuthTime.Unix(), rt.ExpiresAt.UnixNano(),
	)
	return err
}

func (s *SQLStore) GetRefreshToken(ctx context.Context, tokenHash string) (RefreshToken, error) {
	return s.scanRefreshToken(s.db.QueryRowContext(ctx, s.q(`
		SELECT token_hash, family_id, client_id, sub, scope, auth_time, expires_at, used, revoked
		FROM refresh_tokens WHERE token_hash = ?`), tokenHash))
}

func (s *SQLStore) scanRefreshToken(row *sql.Row) (RefreshToken, error) {
	var rt RefreshToken
	var authSec, expNano int64
	var used, revoked int
	err := row.Scan(&rt.TokenHash, &rt.FamilyID, &rt.ClientID, &rt.Sub, &rt.Scope, &authSec, &expNano, &used, &revoked)
	if errors.Is(err, sql.ErrNoRows) {
		return RefreshToken{}, ErrNotFound
	}
	if err != nil {
		return RefreshToken{}, err
	}
	rt.AuthTime = time.Unix(authSec, 0).UTC()
	rt.ExpiresAt = time.Unix(0, expNano).UTC()
	rt.Used = used != 0
	rt.Revoked = revoked != 0
	return rt, nil
}

func (s *SQLStore) RotateRefreshToken(ctx context.Context, oldHash, clientID, newHash string, newExpiresAt time.Time, resolveScope func(string) (string, error)) (RefreshToken, error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return RefreshToken{}, err
	}
	defer tx.Rollback()

	old, err := s.scanRefreshToken(tx.QueryRowContext(ctx, s.q(`
		SELECT token_hash, family_id, client_id, sub, scope, auth_time, expires_at, used, revoked
		FROM refresh_tokens WHERE token_hash = ?`), oldHash))
	if err != nil {
		return RefreshToken{}, err
	}
	if old.ClientID != clientID {
		return RefreshToken{}, ErrNotFound
	}
	if old.Used {
		if _, err := tx.ExecContext(ctx, s.q(`UPDATE refresh_tokens SET revoked = 1 WHERE family_id = ?`), old.FamilyID); err != nil {
			return RefreshToken{}, err
		}
		if err := tx.Commit(); err != nil {
			return RefreshToken{}, err
		}
		return old, ErrRefreshReplay
	}
	if old.Revoked {
		return old, ErrRevoked
	}
	if time.Now().After(old.ExpiresAt) {
		return old, ErrExpired
	}

	scope, err := resolveScope(old.Scope)
	if err != nil {
		return RefreshToken{}, err
	}

	res, err := tx.ExecContext(ctx, s.q(`UPDATE refresh_tokens SET used = 1 WHERE token_hash = ? AND used = 0 AND revoked = 0`), oldHash)
	if err != nil {
		return RefreshToken{}, err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		if _, err := tx.ExecContext(ctx, s.q(`UPDATE refresh_tokens SET revoked = 1 WHERE family_id = ?`), old.FamilyID); err != nil {
			return RefreshToken{}, err
		}
		_ = tx.Commit()
		return old, ErrRefreshReplay
	}

	next := RefreshToken{
		TokenHash: newHash,
		FamilyID:  old.FamilyID,
		ClientID:  old.ClientID,
		Sub:       old.Sub,
		Scope:     scope,
		AuthTime:  old.AuthTime,
		ExpiresAt: newExpiresAt,
	}
	if _, err := tx.ExecContext(ctx, s.q(`
		INSERT INTO refresh_tokens (token_hash, family_id, client_id, sub, scope, auth_time, expires_at, used, revoked)
		VALUES (?, ?, ?, ?, ?, ?, ?, 0, 0)`),
		next.TokenHash, next.FamilyID, next.ClientID, next.Sub, next.Scope, next.AuthTime.Unix(), next.ExpiresAt.UnixNano(),
	); err != nil {
		return RefreshToken{}, err
	}
	return next, tx.Commit()
}

func (s *SQLStore) RevokeRefreshToken(ctx context.Context, tokenHash, clientID string) (bool, error) {
	res, err := s.db.ExecContext(ctx, s.q(`UPDATE refresh_tokens SET revoked = 1 WHERE token_hash = ? AND client_id = ?`), tokenHash, clientID)
	if err != nil {
		return false, err
	}
	n, _ := res.RowsAffected()
	return n > 0, nil
}

func (s *SQLStore) RevokeRefreshTokenFamily(ctx context.Context, familyID string) error {
	_, err := s.db.ExecContext(ctx, s.q(`UPDATE refresh_tokens SET revoked = 1 WHERE family_id = ?`), familyID)
	return err
}

func (s *SQLStore) RevokeJTI(ctx context.Context, jti string, expiresAt time.Time) error {
	_, err := s.db.ExecContext(ctx, s.q(`
		INSERT INTO revoked_jtis (jti, expires_at) VALUES (?, ?)
		ON CONFLICT (jti) DO UPDATE SET expires_at = excluded.expires_at`),
		jti, expiresAt.UnixNano(),
	)
	return err
}

func (s *SQLStore) IsJTIRevoked(ctx context.Context, jti string) (bool, error) {
	var expNano int64
	err := s.db.QueryRowContext(ctx, s.q(`SELECT expires_at FROM revoked_jtis WHERE jti = ?`), jti).Scan(&expNano)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	if time.Now().After(time.Unix(0, expNano)) {
		_, _ = s.db.ExecContext(ctx, s.q(`DELETE FROM revoked_jtis WHERE jti = ?`), jti)
		return false, nil
	}
	return true, nil
}
