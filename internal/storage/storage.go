package storage

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/hamza-m-masood/tinyid/internal/config"
)

var (
	ErrNotFound      = errors.New("not found")
	ErrAlreadyUsed   = errors.New("already used")
	ErrExpired       = errors.New("expired")
	ErrRevoked       = errors.New("revoked")
	ErrRefreshReplay = errors.New("refresh token replay detected")
)

type AuthCode struct {
	Code                string
	ClientID            string
	RedirectURI         string
	Sub                 string
	Scope               string
	Nonce               string
	CodeChallenge       string
	CodeChallengeMethod string
	AuthTime            time.Time
	ExpiresAt           time.Time
	Used                bool
}

type Session struct {
	ID        string
	Sub       string
	AuthTime  time.Time
	ExpiresAt time.Time
}

type RefreshToken struct {
	TokenHash string
	FamilyID  string
	ClientID  string
	Sub       string
	Scope     string
	AuthTime  time.Time
	ExpiresAt time.Time
	Used      bool
	Revoked   bool
}

type ClientStore interface {
	GetClient(id string) (config.Client, bool)
}

type UserStore interface {
	GetUserByUsername(username string) (config.User, bool)
	GetUserBySub(sub string) (config.User, bool)
}

type AuthCodeStore interface {
	SaveAuthCode(ctx context.Context, code AuthCode) error
	ConsumeAuthCode(ctx context.Context, code string) (AuthCode, error)
}

type SessionStore interface {
	SaveSession(ctx context.Context, s Session) error
	GetSession(ctx context.Context, id string) (Session, error)
	DeleteSession(ctx context.Context, id string) error
}

type RefreshTokenStore interface {
	SaveRefreshToken(ctx context.Context, rt RefreshToken) error
	GetRefreshToken(ctx context.Context, tokenHash string) (RefreshToken, error)
	RotateRefreshToken(ctx context.Context, oldHash, clientID, newHash string, newExpiresAt time.Time, resolveScope func(granted string) (string, error)) (RefreshToken, error)
	RevokeRefreshToken(ctx context.Context, tokenHash, clientID string) (bool, error)
	RevokeRefreshTokenFamily(ctx context.Context, familyID string) error
}

type RevokedTokenStore interface {
	RevokeJTI(ctx context.Context, jti string, expiresAt time.Time) error
	IsJTIRevoked(ctx context.Context, jti string) (bool, error)
}

type Store interface {
	AuthCodeStore
	SessionStore
	RefreshTokenStore
	RevokedTokenStore
	Ping(ctx context.Context) error
	Close() error
}

// HashToken returns the SHA-256 hex digest of an opaque token so raw refresh
// tokens are never persisted at rest.
func HashToken(raw string) string {
	sum := sha256.Sum256([]byte(raw))
	return hex.EncodeToString(sum[:])
}

// Open constructs the configured Store (memory, sqlite, or postgres).
func Open(cfg *config.Config) (Store, error) {
	switch cfg.Storage.Driver {
	case "", "memory":
		return NewMemory(), nil
	case "sqlite":
		dsn := cfg.Storage.DSN
		if dsn != ":memory:" && !strings.HasPrefix(dsn, "file:") {
			dsn = cfg.ResolvePath(dsn)
		}
		return NewSQL("sqlite", dsn)
	case "postgres":
		return NewSQL("postgres", cfg.Storage.DSN)
	default:
		return nil, fmt.Errorf("unsupported storage driver %q", cfg.Storage.Driver)
	}
}

// StaticClients implements ClientStore from config.
type StaticClients struct {
	byID map[string]config.Client
}

func NewStaticClients(clients []config.Client) *StaticClients {
	m := make(map[string]config.Client, len(clients))
	for _, c := range clients {
		m[c.ID] = c
	}
	return &StaticClients{byID: m}
}

func (s *StaticClients) GetClient(id string) (config.Client, bool) {
	c, ok := s.byID[id]
	return c, ok
}

// StaticUsers implements UserStore from config.
type StaticUsers struct {
	byUsername map[string]config.User
	bySub      map[string]config.User
}

func NewStaticUsers(users []config.User) *StaticUsers {
	byUser := make(map[string]config.User, len(users))
	bySub := make(map[string]config.User, len(users))
	for _, u := range users {
		byUser[u.PreferredUsername] = u
		bySub[u.Sub] = u
	}
	return &StaticUsers{byUsername: byUser, bySub: bySub}
}

func (s *StaticUsers) GetUserByUsername(username string) (config.User, bool) {
	u, ok := s.byUsername[username]
	return u, ok
}

func (s *StaticUsers) GetUserBySub(sub string) (config.User, bool) {
	u, ok := s.bySub[sub]
	return u, ok
}
