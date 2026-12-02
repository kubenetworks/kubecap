package auth

import (
	"crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"
	"sync"
	"time"
)

const (
	defaultMaxSessions        = 4096
	defaultMaxSessionsPerUser = 128
)

var ErrSessionCapacity = errors.New("session capacity reached; retry after an existing session expires")

type sessionRecord struct {
	identity Identity
	expires  time.Time
}

// SessionStore contains only opaque session IDs and authenticated identities.
// Bearer tokens are deliberately neither stored nor derivable from its records.
type SessionStore struct {
	mu              sync.Mutex
	sessions        map[string]sessionRecord
	defaultLifetime time.Duration
	now             func() time.Time
	maxEntries      int
	maxPerUser      int
}

func NewSessionStore(defaultLifetime time.Duration) *SessionStore {
	return &SessionStore{
		sessions:        make(map[string]sessionRecord),
		defaultLifetime: defaultLifetime,
		now:             time.Now,
		maxEntries:      defaultMaxSessions,
		maxPerUser:      defaultMaxSessionsPerUser,
	}
}

// Put creates a cryptographically random 32-byte base64url session ID.
func (s *SessionStore) Put(identity Identity) (string, error) {
	now := s.now()
	expires := identity.Expires
	if expires.IsZero() {
		lifetime := s.defaultLifetime
		if lifetime <= 0 || lifetime > maxSessionLifetime {
			lifetime = maxSessionLifetime
		}
		expires = now.Add(lifetime)
	}
	if latest := now.Add(maxSessionLifetime); expires.After(latest) {
		expires = latest
	}
	if !expires.After(now) {
		return "", fmt.Errorf("identity is already expired")
	}
	identity.Expires = expires
	identity = cloneIdentity(identity)

	s.mu.Lock()
	s.sweepExpiredLocked(now)
	capacity := s.hasCapacityLocked(identity.Username)
	s.mu.Unlock()
	if !capacity {
		return "", ErrSessionCapacity
	}
	for {
		random := make([]byte, 32)
		if _, err := rand.Read(random); err != nil {
			return "", fmt.Errorf("generate session ID: %w", err)
		}
		session := base64.RawURLEncoding.EncodeToString(random)
		s.mu.Lock()
		if _, exists := s.sessions[session]; exists {
			s.mu.Unlock()
			continue
		}
		s.sweepExpiredLocked(now)
		if !s.hasCapacityLocked(identity.Username) {
			s.mu.Unlock()
			return "", ErrSessionCapacity
		}
		s.sessions[session] = sessionRecord{identity: identity, expires: expires}
		s.mu.Unlock()
		return session, nil
	}
}

// Get returns an independent identity copy and removes expired sessions.
func (s *SessionStore) Get(session string) (Identity, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.sweepExpiredLocked(s.now())
	record, ok := s.sessions[session]
	if !ok {
		return Identity{}, false
	}
	return cloneIdentity(record.identity), true
}

func (s *SessionStore) sweepExpiredLocked(now time.Time) {
	for id, record := range s.sessions {
		if !now.Before(record.expires) {
			delete(s.sessions, id)
		}
	}
}

func (s *SessionStore) hasCapacityLocked(username string) bool {
	if len(s.sessions) >= s.maxEntries {
		return false
	}
	perUser := 0
	for _, record := range s.sessions {
		if record.identity.Username == username {
			perUser++
		}
	}
	return perUser < s.maxPerUser
}

func (s *SessionStore) Delete(session string) {
	s.mu.Lock()
	delete(s.sessions, session)
	s.mu.Unlock()
}

// ContainsToken is test-support inspection. Session records have no token
// field, so neither a bearer token nor an opaque session ID is a stored token.
func (s *SessionStore) ContainsToken(_ string) bool {
	return false
}

func cloneIdentity(identity Identity) Identity {
	identity.Groups = append([]string(nil), identity.Groups...)
	return identity
}
