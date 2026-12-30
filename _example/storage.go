package main

import (
	"bytes"
	"crypto/rand"
	"encoding/base64"
	"fmt"
	"sync"
	"time"

	"github.com/go-webauthn/webauthn/webauthn"

	"github.com/egregors/passkey/v2"
)

type UserStore struct {
	users map[string]*User
	mu    sync.RWMutex
}

func NewUserStore() *UserStore {
	return &UserStore{
		users: make(map[string]*User),
		mu:    sync.RWMutex{},
	}
}

func (s *UserStore) UpdateCredential(userID []byte, credential webauthn.Credential) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	for _, user := range s.users {
		if !bytes.Equal(user.ID, userID) {
			continue
		}
		for i := range user.creds {
			stored := &user.creds[i]
			if bytes.Equal(stored.ID, credential.ID) {
				stored.Authenticator.CloneWarning = stored.Authenticator.CloneWarning || credential.Authenticator.CloneWarning
				if credential.Authenticator.SignCount >= stored.Authenticator.SignCount {
					stored.Authenticator.SignCount = credential.Authenticator.SignCount
					stored.Flags = credential.Flags
				}
				return nil
			}
		}
		return passkey.ErrCredentialNotFound
	}
	return passkey.ErrUserNotFound
}

func (s *UserStore) Get(userID []byte) (passkey.User, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()

	for _, u := range s.users {
		if bytes.Equal(u.WebAuthnID(), userID) {
			return u.snapshot(), nil
		}
	}

	return nil, passkey.ErrUserNotFound
}

func (s *UserStore) GetByName(username string) (passkey.User, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()

	if u, ok := s.users[username]; ok {
		return u.snapshot(), nil
	}

	return nil, passkey.ErrUserNotFound
}

func (s *UserStore) Create(user passkey.NewUser) (passkey.User, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	if _, ok := s.users[user.Username]; ok {
		return nil, fmt.Errorf("%w: user %s already exists", passkey.ErrUserAlreadyExists, user.Username)
	}
	for _, existing := range s.users {
		if bytes.Equal(existing.ID, user.UserID) {
			return nil, passkey.ErrUserAlreadyExists
		}
	}

	u := &User{
		ID:    user.UserID,
		Name:  user.Username,
		creds: []webauthn.Credential{user.Credential},
	}
	stored := u.snapshot()
	s.users[user.Username] = stored
	return stored.snapshot(), nil
}

type SessionStore[T any] struct {
	sessions map[string]T
	mu       sync.Mutex
}

const sessionStoreCapacity = 1024

func NewSessionStore[T any]() *SessionStore[T] {
	return &SessionStore[T]{
		sessions: make(map[string]T),
	}
}

func genSessionID() (string, error) {
	b := make([]byte, 32)
	_, err := rand.Read(b)
	if err != nil {
		return "", err
	}

	return base64.URLEncoding.EncodeToString(b), nil
}

func (s *SessionStore[T]) Create(data T) (string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	now := time.Now()
	for token, session := range s.sessions {
		if !now.Before(sessionExpiration(session)) {
			delete(s.sessions, token)
		}
	}
	if !now.Before(sessionExpiration(data)) {
		return "", fmt.Errorf("session has expired")
	}
	if len(s.sessions) >= sessionStoreCapacity {
		return "", passkey.ErrSessionStoreFull
	}
	for {
		token, err := genSessionID()
		if err != nil {
			return "", err
		}
		if _, exists := s.sessions[token]; !exists {
			s.sessions[token] = data
			return token, nil
		}
	}
}

func (s *SessionStore[T]) Get(token string) (*T, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()

	val, ok := s.sessions[token]
	if !ok || !time.Now().Before(sessionExpiration(val)) {
		delete(s.sessions, token)
		return nil, false
	}
	return &val, true
}

func (s *SessionStore[T]) Consume(token string) (*T, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()

	val, ok := s.sessions[token]
	delete(s.sessions, token)
	if !ok || !time.Now().Before(sessionExpiration(val)) {
		return nil, false
	}
	return &val, true
}

func (s *SessionStore[T]) Delete(token string) {
	s.mu.Lock()
	defer s.mu.Unlock()

	delete(s.sessions, token)
}

func sessionExpiration(data any) time.Time {
	switch v := data.(type) {
	case webauthn.SessionData:
		return v.Expires
	case passkey.RegistrationSessionData:
		return v.Expires
	case passkey.UserSessionData:
		return v.Expires
	default:
		return time.Time{}
	}
}

var _ passkey.RenewableUserSessionStore = (*RenewableUserSessionStore)(nil)

// RenewableUserSessionStore is an in-memory reference implementation of
// passkey.RenewableUserSessionStore. All methods share one record map, capacity
// limit, and mutex so Delete and ExtendRenewable serialize cleanly.
type RenewableUserSessionStore struct {
	mu       sync.Mutex
	sessions map[string]passkey.RenewableUserSessionData
}

// NewRenewableUserSessionStore creates an empty in-memory renewable user session store.
func NewRenewableUserSessionStore() *RenewableUserSessionStore {
	return &RenewableUserSessionStore{
		sessions: make(map[string]passkey.RenewableUserSessionData),
	}
}

func (s *RenewableUserSessionStore) Create(data passkey.UserSessionData) (string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	now := time.Now()
	s.evictExpiredLocked(now)
	if data.Expires.IsZero() || !now.Before(data.Expires) {
		return "", fmt.Errorf("session has expired")
	}
	return s.insertLocked(passkey.RenewableUserSessionData{
		Session: cloneUserSession(data),
	})
}

func (s *RenewableUserSessionStore) CreateRenewable(data passkey.RenewableUserSessionData) (string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	now := time.Now()
	s.evictExpiredLocked(now)
	rec := cloneRenewableSession(data)
	if !isValidRenewableRecord(rec, now) {
		return "", fmt.Errorf("invalid renewable session")
	}
	return s.insertLocked(rec)
}

func (s *RenewableUserSessionStore) Get(token string) (*passkey.UserSessionData, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()

	rec, ok := s.sessions[token]
	if !ok || isExpiredSessionRecord(rec, time.Now()) {
		delete(s.sessions, token)
		return nil, false
	}
	out := cloneUserSession(rec.Session)
	return &out, true
}

func (s *RenewableUserSessionStore) GetRenewable(token string) (*passkey.RenewableUserSessionData, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()

	now := time.Now()
	rec, ok := s.sessions[token]
	if !ok {
		return nil, false
	}
	if isExpiredSessionRecord(rec, now) {
		delete(s.sessions, token)
		return nil, false
	}
	if !isValidRenewableRecord(rec, now) {
		return nil, false
	}
	out := cloneRenewableSession(rec)
	return &out, true
}

func (s *RenewableUserSessionStore) Consume(token string) (*passkey.UserSessionData, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()

	rec, ok := s.sessions[token]
	delete(s.sessions, token)
	if !ok || isExpiredSessionRecord(rec, time.Now()) {
		return nil, false
	}
	out := cloneUserSession(rec.Session)
	return &out, true
}

func (s *RenewableUserSessionStore) Delete(token string) {
	s.mu.Lock()
	defer s.mu.Unlock()

	delete(s.sessions, token)
}

func (s *RenewableUserSessionStore) ExtendRenewable(token string, expected passkey.RenewableUserSessionData, newExpires time.Time) (passkey.SessionRenewalResult, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	now := time.Now()
	current, ok := s.sessions[token]
	if !ok {
		return passkey.SessionRenewalInvalid, nil
	}
	if isExpiredSessionRecord(current, now) {
		delete(s.sessions, token)
		return passkey.SessionRenewalInvalid, nil
	}
	if !isValidRenewableRecord(current, now) {
		return passkey.SessionRenewalInvalid, nil
	}

	exp := cloneRenewableSession(expected)
	next := newExpires.UTC()
	if exp.Session.Purpose != current.Session.Purpose ||
		len(exp.Session.UserID) == 0 || !bytes.Equal(exp.Session.UserID, current.Session.UserID) ||
		exp.Session.Expires.IsZero() || exp.AbsoluteExpires.IsZero() ||
		!exp.AbsoluteExpires.Equal(current.AbsoluteExpires) ||
		next.IsZero() || next.After(current.AbsoluteExpires) || !next.After(exp.Session.Expires) {
		return passkey.SessionRenewalInvalid, nil
	}

	if !current.Session.Expires.Equal(exp.Session.Expires) {
		if current.Session.Expires.After(exp.Session.Expires) {
			return passkey.SessionRenewalAlreadyExtended, nil
		}
		return passkey.SessionRenewalInvalid, nil
	}

	current.Session.Expires = next
	s.sessions[token] = current
	return passkey.SessionRenewalExtended, nil
}

func (s *RenewableUserSessionStore) evictExpiredLocked(now time.Time) {
	for token, rec := range s.sessions {
		if isExpiredSessionRecord(rec, now) {
			delete(s.sessions, token)
		}
	}
}

func (s *RenewableUserSessionStore) insertLocked(rec passkey.RenewableUserSessionData) (string, error) {
	if len(s.sessions) >= sessionStoreCapacity {
		return "", passkey.ErrSessionStoreFull
	}
	for {
		token, err := genSessionID()
		if err != nil {
			return "", err
		}
		if _, exists := s.sessions[token]; !exists {
			s.sessions[token] = rec
			return token, nil
		}
	}
}

func isExpiredSessionRecord(rec passkey.RenewableUserSessionData, now time.Time) bool {
	if rec.Session.Expires.IsZero() || !now.Before(rec.Session.Expires) {
		return true
	}
	if !rec.AbsoluteExpires.IsZero() {
		return !now.Before(rec.AbsoluteExpires) || rec.Session.Expires.After(rec.AbsoluteExpires)
	}
	return false
}

func isValidRenewableRecord(rec passkey.RenewableUserSessionData, now time.Time) bool {
	return rec.Session.Purpose != "" &&
		len(rec.Session.UserID) > 0 &&
		!rec.Session.Expires.IsZero() &&
		!rec.AbsoluteExpires.IsZero() &&
		!rec.Session.Expires.After(rec.AbsoluteExpires) &&
		now.Before(rec.Session.Expires) &&
		now.Before(rec.AbsoluteExpires)
}

func cloneUserSession(s passkey.UserSessionData) passkey.UserSessionData {
	return passkey.UserSessionData{
		Purpose: s.Purpose,
		UserID:  bytes.Clone(s.UserID),
		Expires: s.Expires,
	}
}

func cloneRenewableSession(rec passkey.RenewableUserSessionData) passkey.RenewableUserSessionData {
	return passkey.RenewableUserSessionData{
		Session: passkey.UserSessionData{
			Purpose: rec.Session.Purpose,
			UserID:  bytes.Clone(rec.Session.UserID),
			Expires: rec.Session.Expires.UTC(),
		},
		AbsoluteExpires: rec.AbsoluteExpires.UTC(),
	}
}
