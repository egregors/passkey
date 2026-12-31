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
type UserSessionStore struct {
	mu     sync.Mutex
	tokens map[string]*logicalUserSession
}

func NewUserSessionStore() *UserSessionStore {
	return &UserSessionStore{tokens: make(map[string]*logicalUserSession)}
}

func (s *UserSessionStore) Create(data passkey.UserSessionData) (string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	now := time.Now()
	live := 0
	for token, rec := range s.tokens {
		if token != rec.currentToken {
			continue
		}
		if !now.Before(rec.data.IdleExpiresAt) || !now.Before(rec.data.AbsoluteExpiresAt) {
			s.deleteSession(rec)
			continue
		}
		if rec.prevToken != "" && !now.Before(rec.graceUntil) {
			s.clearPrevToken(rec)
		}
		live++
	}
	if err := data.Validate(now); err != nil {
		return "", errors.New("invalid or expired user session")
	}
	if live >= sessionStoreCapacity {
		return "", passkey.ErrSessionStoreFull
	}

	token, err := allocateUniqueToken(s.tokens, genSessionID)
	if err != nil {
		return "", err
	}
	s.tokens[token] = &logicalUserSession{currentToken: token, data: cloneUserSession(data)}
	return token, nil
}

func (s *UserSessionStore) Access(token string, mode passkey.SessionAccessMode, policy passkey.SessionPolicy) (passkey.SessionAccessResult, bool, error) {
	if mode != passkey.SessionAccessPassive && mode != passkey.SessionAccessActive {
		return passkey.SessionAccessResult{}, false, errors.New("invalid session access mode")
	}
	if err := policy.ValidateOrder(); err != nil {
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
	if rec.prevToken != "" && !now.Before(rec.graceUntil) {
		s.clearPrevToken(rec)
	}
	isCurrent := token == rec.currentToken
	if !isCurrent && token != rec.prevToken {
		return passkey.SessionAccessResult{}, false, nil
	}

	res, valid := passkey.EvaluateSessionAccess(rec.data, now, mode, policy, isCurrent, rec.graceUntil)
	if !valid {
		if isCurrent || !now.Before(rec.data.IdleExpiresAt) || !now.Before(rec.data.AbsoluteExpiresAt) {
			s.deleteSession(rec)
		} else {
			s.clearPrevToken(rec)
		}
		return passkey.SessionAccessResult{}, false, nil
	}

	switch res.Outcome {
	case passkey.SessionAccessRotated:
		newToken, err := allocateUniqueToken(s.tokens, genSessionID)
		if err != nil {
			return passkey.SessionAccessResult{}, false, errors.New("can't generate session token")
		}
		s.clearPrevToken(rec)
		rec.prevToken, rec.graceUntil, rec.currentToken = rec.currentToken, res.GraceUntil, newToken
		rec.data = cloneUserSession(res.Session)
		s.tokens[newToken] = rec
		res.NewToken = newToken
	case passkey.SessionAccessCurrent:
		if mode == passkey.SessionAccessActive {
			rec.data = cloneUserSession(res.Session)
		}
	}
	return res, true, nil
}

func (s *UserSessionStore) Revoke(token string) error {
	if token == "" {
		return nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()

	rec, ok := s.tokens[token]
	if !ok {
		return nil
	}
	if rec.prevToken != "" && !time.Now().Before(rec.graceUntil) {
		s.clearPrevToken(rec)
		if token != rec.currentToken {
			return nil
		}
	}
	s.deleteSession(rec)
	return nil
}

func (s *UserSessionStore) clearPrevToken(rec *logicalUserSession) {
	if rec.prevToken != "" {
		delete(s.tokens, rec.prevToken)
		rec.prevToken, rec.graceUntil = "", time.Time{}
	}
}

func (s *UserSessionStore) deleteSession(rec *logicalUserSession) {
	s.clearPrevToken(rec)
	delete(s.tokens, rec.currentToken)
}

func allocateUniqueToken(tokens map[string]*logicalUserSession, gen func() (string, error)) (string, error) {
	for range maxTokenGenerationAttempts {
		token, err := gen()
		if err != nil || token == "" {
			return "", errors.New("can't generate session token")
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
