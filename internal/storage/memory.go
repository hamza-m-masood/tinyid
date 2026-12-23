package storage

import (
	"context"
	"sync"
	"time"
)

// MemoryStore is a concurrency-safe in-memory Store for single-replica use.
type MemoryStore struct {
	mu       sync.Mutex
	codes    map[string]AuthCode
	sessions map[string]Session
	refresh  map[string]RefreshToken
	revoked  map[string]time.Time
}

func NewMemory() *MemoryStore {
	return &MemoryStore{
		codes:    map[string]AuthCode{},
		sessions: map[string]Session{},
		refresh:  map[string]RefreshToken{},
		revoked:  map[string]time.Time{},
	}
}

func (m *MemoryStore) Ping(context.Context) error { return nil }
func (m *MemoryStore) Close() error               { return nil }

func (m *MemoryStore) SaveAuthCode(_ context.Context, code AuthCode) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.codes[code.Code] = code
	return nil
}

func (m *MemoryStore) ConsumeAuthCode(_ context.Context, code string) (AuthCode, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	ac, ok := m.codes[code]
	if !ok {
		return AuthCode{}, ErrNotFound
	}
	if ac.Used {
		return ac, ErrAlreadyUsed
	}
	if time.Now().After(ac.ExpiresAt) {
		delete(m.codes, code)
		return AuthCode{}, ErrExpired
	}
	ac.Used = true
	m.codes[code] = ac
	return ac, nil
}

func (m *MemoryStore) SaveSession(_ context.Context, s Session) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.sessions[s.ID] = s
	return nil
}

func (m *MemoryStore) GetSession(_ context.Context, id string) (Session, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	s, ok := m.sessions[id]
	if !ok {
		return Session{}, ErrNotFound
	}
	if time.Now().After(s.ExpiresAt) {
		delete(m.sessions, id)
		return Session{}, ErrNotFound
	}
	return s, nil
}

func (m *MemoryStore) DeleteSession(_ context.Context, id string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	delete(m.sessions, id)
	return nil
}

func (m *MemoryStore) SaveRefreshToken(_ context.Context, rt RefreshToken) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.refresh[rt.TokenHash] = rt
	return nil
}

func (m *MemoryStore) GetRefreshToken(_ context.Context, tokenHash string) (RefreshToken, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	rt, ok := m.refresh[tokenHash]
	if !ok {
		return RefreshToken{}, ErrNotFound
	}
	return rt, nil
}

func (m *MemoryStore) RotateRefreshToken(_ context.Context, oldHash, clientID, newHash string, newExpiresAt time.Time, resolveScope func(string) (string, error)) (RefreshToken, error) {
	m.mu.Lock()
	defer m.mu.Unlock()

	old, ok := m.refresh[oldHash]
	if !ok || old.ClientID != clientID {
		return RefreshToken{}, ErrNotFound
	}
	if old.Used {
		// Replay of an already-rotated token: revoke the entire family (RFC 6749 §10.4).
		for k, v := range m.refresh {
			if v.FamilyID == old.FamilyID {
				v.Revoked = true
				m.refresh[k] = v
			}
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

	old.Used = true
	m.refresh[oldHash] = old

	next := RefreshToken{
		TokenHash: newHash,
		FamilyID:  old.FamilyID,
		ClientID:  old.ClientID,
		Sub:       old.Sub,
		Scope:     scope,
		AuthTime:  old.AuthTime,
		ExpiresAt: newExpiresAt,
	}
	m.refresh[newHash] = next
	return next, nil
}

func (m *MemoryStore) RevokeRefreshToken(_ context.Context, tokenHash, clientID string) (bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	rt, ok := m.refresh[tokenHash]
	if !ok || rt.ClientID != clientID {
		return false, nil
	}
	rt.Revoked = true
	m.refresh[tokenHash] = rt
	return true, nil
}

func (m *MemoryStore) RevokeRefreshTokenFamily(_ context.Context, familyID string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	for k, v := range m.refresh {
		if v.FamilyID == familyID {
			v.Revoked = true
			m.refresh[k] = v
		}
	}
	return nil
}

func (m *MemoryStore) RevokeJTI(_ context.Context, jti string, expiresAt time.Time) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.revoked[jti] = expiresAt
	return nil
}

func (m *MemoryStore) IsJTIRevoked(_ context.Context, jti string) (bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	exp, ok := m.revoked[jti]
	if !ok {
		return false, nil
	}
	if time.Now().After(exp) {
		delete(m.revoked, jti)
		return false, nil
	}
	return true, nil
}
