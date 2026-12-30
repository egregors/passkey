package main

import (
	"bytes"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"
	"sync"
	"time"

	"github.com/go-webauthn/webauthn/webauthn"

	"github.com/egregors/passkey/v3"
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
	default:
		return time.Time{}
	}
}

const maxTokenGenerationAttempts = 8

type logicalUserSession struct {
	currentToken string
	prevToken    string
	graceUntil   time.Time
	data         passkey.UserSessionData
}

// UserSessionStore is an in-memory reference implementation of passkey.UserSessionStore.
// A single mutex serializes creation, access, rotation, grace checks, and revocation.
type UserSessionStore struct {
	mu       sync.Mutex
	sessions map[*logicalUserSession]struct{}
	tokens   map[string]*logicalUserSession
}

func NewUserSessionStore() *UserSessionStore {
	return &UserSessionStore{
		sessions: make(map[*logicalUserSession]struct{}),
		tokens:   make(map[string]*logicalUserSession),
	}
}

func (s *UserSessionStore) Create(data passkey.UserSessionData) (string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	now := time.Now()
	s.reclaimExpiredLocked(now)

	// Passive evaluation validates purpose, identity, timestamps, and liveness;
	// DefaultSessionPolicy only satisfies the policy-order check in passive mode.
	eval, ok := passkey.EvaluateSessionAccess(data, now, passkey.SessionAccessPassive, passkey.DefaultSessionPolicy(), true, time.Time{})
	if !ok {
		return "", errors.New("invalid or expired user session")
	}
	if len(s.sessions) >= sessionStoreCapacity {
		return "", passkey.ErrSessionStoreFull
	}

	token, err := s.uniqueTokenLocked()
	if err != nil {
		return "", err
	}
	rec := &logicalUserSession{
		currentToken: token,
		data:         eval.Session,
	}
	s.sessions[rec] = struct{}{}
	s.tokens[token] = rec
	return token, nil
}

func (s *UserSessionStore) Access(token string, mode passkey.SessionAccessMode, policy passkey.SessionPolicy) (passkey.SessionAccessResult, bool, error) {
	if mode != passkey.SessionAccessPassive && mode != passkey.SessionAccessActive {
		return passkey.SessionAccessResult{}, false, errors.New("invalid session access mode")
	}
	if policy.GracePeriod <= 0 || policy.GracePeriod >= policy.RotationInterval ||
		policy.RotationInterval >= policy.IdleTimeout || policy.IdleTimeout >= policy.AbsoluteTimeout {
		return passkey.SessionAccessResult{}, false, errors.New("invalid session policy")
	}
	if token == "" {
		return passkey.SessionAccessResult{}, false, nil
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	now := time.Now()
	rec, ok := s.tokens[token]
	if !ok {
		return passkey.SessionAccessResult{}, false, nil
	}

	s.reclaimPrevTokenLocked(rec, now)
	isCurrent := token == rec.currentToken
	if !isCurrent && token != rec.prevToken {
		return passkey.SessionAccessResult{}, false, nil
	}

	eval, valid := passkey.EvaluateSessionAccess(rec.data, now, mode, policy, isCurrent, rec.graceUntil)
	if !valid {
		if isCurrent || !now.Before(rec.data.IdleExpiresAt) || !now.Before(rec.data.AbsoluteExpiresAt) {
			s.deleteSessionLocked(rec)
		} else {
			s.clearPrevTokenLocked(rec)
		}
		return passkey.SessionAccessResult{}, false, nil
	}

	if eval.Outcome == passkey.SessionAccessRotated {
		newToken, err := s.uniqueTokenLocked()
		if err != nil {
			return passkey.SessionAccessResult{}, false, errors.New("can't generate session token")
		}
		// Never chain aliases: discard any prior grace token before demoting current.
		s.clearPrevTokenLocked(rec)
		rec.prevToken = rec.currentToken
		rec.graceUntil = eval.GraceUntil
		rec.currentToken = newToken
		rec.data = eval.Session
		s.tokens[newToken] = rec
		return passkey.SessionAccessResult{
			Outcome:    passkey.SessionAccessRotated,
			Session:    cloneUserSession(rec.data),
			NewToken:   newToken,
			GraceUntil: eval.GraceUntil,
		}, true, nil
	}

	if eval.Outcome == passkey.SessionAccessCurrent {
		if mode == passkey.SessionAccessActive {
			rec.data = eval.Session
		}
		return passkey.SessionAccessResult{
			Outcome: passkey.SessionAccessCurrent,
			Session: cloneUserSession(rec.data),
		}, true, nil
	}

	return passkey.SessionAccessResult{
		Outcome:    passkey.SessionAccessGrace,
		Session:    cloneUserSession(rec.data),
		GraceUntil: rec.graceUntil,
	}, true, nil
}

func (s *UserSessionStore) Revoke(token string) error {
	if token == "" {
		return nil
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	now := time.Now()
	rec, ok := s.tokens[token]
	if !ok {
		return nil
	}

	s.reclaimPrevTokenLocked(rec, now)
	if token != rec.currentToken && token != rec.prevToken {
		// An expired previous alias must never revoke the live current session.
		return nil
	}

	s.deleteSessionLocked(rec)
	return nil
}

func (s *UserSessionStore) reclaimExpiredLocked(now time.Time) {
	for rec := range s.sessions {
		if !now.Before(rec.data.IdleExpiresAt) || !now.Before(rec.data.AbsoluteExpiresAt) {
			s.deleteSessionLocked(rec)
			continue
		}
		s.reclaimPrevTokenLocked(rec, now)
	}
}

func (s *UserSessionStore) reclaimPrevTokenLocked(rec *logicalUserSession, now time.Time) {
	if rec.prevToken != "" && (rec.graceUntil.IsZero() || !now.Before(rec.graceUntil)) {
		s.clearPrevTokenLocked(rec)
	}
}

func (s *UserSessionStore) clearPrevTokenLocked(rec *logicalUserSession) {
	if rec.prevToken != "" {
		delete(s.tokens, rec.prevToken)
		rec.prevToken = ""
		rec.graceUntil = time.Time{}
	}
}

func (s *UserSessionStore) deleteSessionLocked(rec *logicalUserSession) {
	s.clearPrevTokenLocked(rec)
	delete(s.tokens, rec.currentToken)
	delete(s.sessions, rec)
}

func (s *UserSessionStore) uniqueTokenLocked() (string, error) {
	return allocateUniqueToken(s.tokens, genSessionID)
}

func allocateUniqueToken(tokens map[string]*logicalUserSession, gen func() (string, error)) (string, error) {
	for range maxTokenGenerationAttempts {
		token, err := gen()
		if err != nil {
			return "", err
		}
		if token == "" {
			return "", errors.New("empty session token")
		}
		if _, exists := tokens[token]; !exists {
			return token, nil
		}
	}
	return "", errors.New("can't allocate unique session token")
}

func cloneUserSession(s passkey.UserSessionData) passkey.UserSessionData {
	s.UserID = bytes.Clone(s.UserID)
	return s
}
