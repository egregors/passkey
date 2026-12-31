package passkey

import (
	"bytes"
	"encoding/gob"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/go-webauthn/webauthn/webauthn"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"
)

func TestAuthRejectsInvalidSessionRecords(t *testing.T) {
	now := time.Now()
	valid := UserSessionData{
		Purpose:           userSessionPurpose,
		UserID:            []byte("user"),
		CreatedAt:         now.Add(-time.Minute),
		LastActiveAt:      now.Add(-time.Second),
		IdleExpiresAt:     now.Add(29 * time.Minute),
		RotateAt:          now.Add(14 * time.Minute),
		AbsoluteExpiresAt: now.Add(7 * time.Hour),
	}

	tests := []struct {
		name    string
		mode    SessionAccessMode
		outcome SessionAccessOutcome
		mutate  func(*SessionAccessResult)
	}{
		{
			name:   "zero outcome",
			mutate: func(r *SessionAccessResult) { r.Outcome = 0 },
		},
		{
			name:   "legacy v1 purpose",
			mutate: func(r *SessionAccessResult) { r.Session.Purpose = "passkey:user-session:v1" },
		},
		{
			name:   "wrong purpose",
			mutate: func(r *SessionAccessResult) { r.Session.Purpose = "passkey:login:v1" },
		},
		{
			name:   "unknown version",
			mutate: func(r *SessionAccessResult) { r.Session.Purpose = "passkey:user-session:v3" },
		},
		{
			name:   "missing purpose",
			mutate: func(r *SessionAccessResult) { r.Session.Purpose = "" },
		},
		{
			name:   "empty identity",
			mutate: func(r *SessionAccessResult) { r.Session.UserID = nil },
		},
		{
			name:   "missing created",
			mutate: func(r *SessionAccessResult) { r.Session.CreatedAt = time.Time{} },
		},
		{
			name:   "missing last active",
			mutate: func(r *SessionAccessResult) { r.Session.LastActiveAt = time.Time{} },
		},
		{
			name:   "missing idle",
			mutate: func(r *SessionAccessResult) { r.Session.IdleExpiresAt = time.Time{} },
		},
		{
			name:   "missing rotate",
			mutate: func(r *SessionAccessResult) { r.Session.RotateAt = time.Time{} },
		},
		{
			name:   "missing absolute",
			mutate: func(r *SessionAccessResult) { r.Session.AbsoluteExpiresAt = time.Time{} },
		},
		{
			name:   "idle exceeds absolute",
			mutate: func(r *SessionAccessResult) { r.Session.IdleExpiresAt = r.Session.AbsoluteExpiresAt.Add(time.Second) },
		},
		{
			name:   "rotate before created",
			mutate: func(r *SessionAccessResult) { r.Session.RotateAt = r.Session.CreatedAt.Add(-time.Second) },
		},
		{
			name:   "rotate exceeds idle active",
			mutate: func(r *SessionAccessResult) { r.Session.RotateAt = r.Session.IdleExpiresAt.Add(time.Second) },
		},
		{
			name:   "rotate exceeds idle passive",
			mode:   SessionAccessPassive,
			mutate: func(r *SessionAccessResult) { r.Session.RotateAt = r.Session.IdleExpiresAt.Add(time.Second) },
		},
		{
			name:   "rotate exceeds absolute",
			mutate: func(r *SessionAccessResult) { r.Session.RotateAt = r.Session.AbsoluteExpiresAt.Add(time.Second) },
		},
		{
			name: "expired idle",
			mutate: func(r *SessionAccessResult) {
				r.Session.LastActiveAt = now.Add(-2 * time.Second)
				r.Session.IdleExpiresAt = now.Add(-time.Second)
				r.Session.RotateAt = r.Session.IdleExpiresAt
			},
		},
		{
			name: "idle deadline reached",
			mutate: func(r *SessionAccessResult) {
				r.Session.IdleExpiresAt = now
				r.Session.RotateAt = now
			},
		},
		{
			name: "expired absolute",
			mutate: func(r *SessionAccessResult) {
				exp := now.Add(-time.Second)
				r.Session.LastActiveAt = now.Add(-2 * time.Second)
				r.Session.AbsoluteExpiresAt = exp
				r.Session.IdleExpiresAt = exp
				r.Session.RotateAt = exp
			},
		},
		{
			name: "overdue active current",
			mutate: func(r *SessionAccessResult) {
				r.Session.LastActiveAt = now
				r.Session.RotateAt = now
			},
		},
		{
			name: "active current overdue at start",
			mutate: func(r *SessionAccessResult) {
				r.Session.LastActiveAt = now.Add(-2 * time.Second)
				r.Session.RotateAt = now.Add(-time.Second)
			},
		},
		{
			name:   "current with new token",
			mutate: func(r *SessionAccessResult) { r.NewToken = "unexpected" },
		},
		{
			name:   "current with grace deadline",
			mutate: func(r *SessionAccessResult) { r.GraceUntil = now.Add(time.Second) },
		},
		{
			name:    "rotated on passive route",
			mode:    SessionAccessPassive,
			outcome: SessionAccessRotated,
		},
		{
			name:    "rotated without new token",
			outcome: SessionAccessRotated,
			mutate:  func(r *SessionAccessResult) { r.NewToken = "" },
		},
		{
			name:    "rotated to same token",
			outcome: SessionAccessRotated,
			mutate:  func(r *SessionAccessResult) { r.NewToken = "token" },
		},
		{
			name:    "rotated invalid cookie token",
			outcome: SessionAccessRotated,
			mutate:  func(r *SessionAccessResult) { r.NewToken = "bad;token" },
		},
		{
			name:    "rotated without grace",
			outcome: SessionAccessRotated,
			mutate:  func(r *SessionAccessResult) { r.GraceUntil = time.Time{} },
		},
		{
			name:    "rotated grace not after active",
			outcome: SessionAccessRotated,
			mutate:  func(r *SessionAccessResult) { r.GraceUntil = r.Session.LastActiveAt },
		},
		{
			name:    "rotated grace exceeds policy",
			outcome: SessionAccessRotated,
			mutate:  func(r *SessionAccessResult) { r.GraceUntil = r.Session.LastActiveAt.Add(time.Minute) },
		},
		{
			name:    "rotated grace past rotateAt",
			outcome: SessionAccessRotated,
			mutate: func(r *SessionAccessResult) {
				r.Session.RotateAt = r.Session.LastActiveAt.Add(10 * time.Second)
				r.GraceUntil = r.Session.LastActiveAt.Add(20 * time.Second)
			},
		},
		{
			name:    "rotated rotateAt exceeds policy",
			outcome: SessionAccessRotated,
			mutate:  func(r *SessionAccessResult) { r.Session.RotateAt = r.Session.LastActiveAt.Add(20 * time.Minute) },
		},
		{
			name:    "rotated rotateAt past idle",
			outcome: SessionAccessRotated,
			mutate:  func(r *SessionAccessResult) { r.Session.IdleExpiresAt = r.Session.LastActiveAt.Add(5 * time.Minute) },
		},
		{
			name:    "rotated grace past absolute",
			outcome: SessionAccessRotated,
			mutate:  func(r *SessionAccessResult) { r.GraceUntil = r.Session.AbsoluteExpiresAt.Add(time.Second) },
		},
		{
			name:    "grace with new token",
			outcome: SessionAccessGrace,
			mutate:  func(r *SessionAccessResult) { r.NewToken = "leaked" },
		},
		{
			name:    "grace without deadline",
			outcome: SessionAccessGrace,
			mutate:  func(r *SessionAccessResult) { r.GraceUntil = time.Time{} },
		},
		{
			name:    "grace deadline expired",
			outcome: SessionAccessGrace,
			mutate:  func(r *SessionAccessResult) { r.GraceUntil = now },
		},
		{
			name:    "grace exceeds policy",
			outcome: SessionAccessGrace,
			mutate:  func(r *SessionAccessResult) { r.GraceUntil = r.Session.LastActiveAt.Add(time.Minute) },
		},
		{
			name:    "grace past rotateAt",
			outcome: SessionAccessGrace,
			mutate: func(r *SessionAccessResult) {
				r.Session.RotateAt = now.Add(5 * time.Second)
				r.GraceUntil = now.Add(10 * time.Second)
			},
		},
		{
			name:    "grace past absolute",
			outcome: SessionAccessGrace,
			mutate:  func(r *SessionAccessResult) { r.GraceUntil = r.Session.AbsoluteExpiresAt.Add(time.Second) },
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			mode := tt.mode
			if mode == 0 {
				mode = SessionAccessActive
			}
			result := SessionAccessResult{
				Outcome: tt.outcome,
				Session: cloneSessionData(valid),
			}
			if result.Outcome == 0 {
				result.Outcome = SessionAccessCurrent
			}
			switch result.Outcome {
			case SessionAccessRotated:
				result.NewToken = "next-token"
				result.GraceUntil = valid.LastActiveAt.Add(10 * time.Second)
			case SessionAccessGrace:
				result.GraceUntil = now.Add(time.Second)
			}
			if tt.mutate != nil {
				tt.mutate(&result)
			}

			store := NewMockUserSessionStore(t)
			store.On("Access", "token", mode, DefaultSessionPolicy()).Return(result, true, nil).Once()
			p := &Passkey{userSessionStore: store, sessionPolicy: DefaultSessionPolicy()}
			p.setupCookieSettings()
			succeeded, reached := false, false
			mw := p.Auth
			if mode == SessionAccessPassive {
				mw = p.AuthPassive
			}
			handler := mw("user", func(http.ResponseWriter, *http.Request) { succeeded = true }, nil)(
				http.HandlerFunc(func(http.ResponseWriter, *http.Request) { reached = true }),
			)
			rec := serveWithCookie(handler, p.cookieSettings.userSessionName, "token", nil)
			assert.Equal(t, http.StatusUnauthorized, rec.Code)
			assert.False(t, succeeded)
			assert.False(t, reached)
			assert.Empty(t, rec.Result().Cookies())
		})
	}
}

func TestSessionPurposeWithSharedBackend(t *testing.T) {
	for _, codec := range []sessionTestCodec{
		{name: "JSON", encode: json.Marshal, decode: json.Unmarshal},
		{name: "gob", encode: func(v any) ([]byte, error) {
			var buf bytes.Buffer
			err := gob.NewEncoder(&buf).Encode(v)
			return buf.Bytes(), err
		}, decode: func(data []byte, v any) error {
			return gob.NewDecoder(bytes.NewReader(data)).Decode(v)
		}},
	} {
		t.Run(codec.name, func(t *testing.T) {
			f := newLoginReplayFixture(t)
			originalLoginStore := f.p.loginSessionStore
			records := &loginReplayStore[[]byte]{data: make(map[string][]byte)}
			loginStore := &encodedSessionStore[webauthn.SessionData]{records: records, codec: codec}
			userStore := &encodedUserSessionStore{encodedSessionStore[UserSessionData]{records: records, codec: codec}}
			f.p.loginSessionStore = loginStore
			f.p.userSessionStore = userStore
			f.users.On("GetByName", "replay-user").Return(f.user, nil).Once()
			begin := httptest.NewRecorder()
			f.p.mux.ServeHTTP(begin, withAllowedOrigin(httptest.NewRequest(http.MethodPost, pathLoginBegin, body("username", "replay-user"))))
			require.Equal(t, http.StatusOK, begin.Code)
			cookies := begin.Result().Cookies()
			require.Len(t, cookies, 1)
			loginToken := cookies[0].Value
			raw, ok := records.Get(loginToken)
			require.True(t, ok, "backend must hold raw serialized ceremony record")
			var decoded UserSessionData
			require.NoError(t, codec.decode(*raw, &decoded), "backend must permit cross-type decoding to exercise the attack")
			if codec.name == "gob" {
				assert.Equal(t, f.userID, decoded.UserID)
			}

			succeeded, reached := 0, 0
			key := AuthUserIDKey("user")
			protected := f.p.Auth(key, func(http.ResponseWriter, *http.Request) {
				succeeded++
			}, Unauthorized)(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				reached++
				uid, valid := UserIDFromCtx(r.Context(), key)
				assert.True(t, valid)
				assert.Equal(t, f.userID, uid)
				w.WriteHeader(http.StatusNoContent)
			}))
			assert.Equal(t, http.StatusUnauthorized, serveWithCookie(protected, f.p.cookieSettings.userSessionName, loginToken, nil).Code)
			assert.Zero(t, succeeded)
			assert.Zero(t, reached)
			f.users.AssertNumberOfCalls(t, "Get", 0)

			// Move the fixture's signed ceremony into the same serialized backend.
			session, ok := originalLoginStore.Consume(f.token)
			require.True(t, ok)
			var err error
			f.token, err = loginStore.Create(*session)
			require.NoError(t, err)
			f.users.On("Get", f.userID).Return(f.user, nil).Once()
			f.users.On("UpdateCredential", f.userID, mock.AnythingOfType("webauthn.Credential")).Return(nil).Once()
			finish := f.finish(f.assertion)
			require.Equal(t, http.StatusOK, finish.Code)
			userToken := findCookie(t, finish, f.p.cookieSettings.userSessionName).Value
			require.NotEmpty(t, userToken)
			assert.Equal(t, http.StatusNoContent, serveWithCookie(protected, f.p.cookieSettings.userSessionName, userToken, nil).Code)
			assert.Equal(t, 1, succeeded)
			assert.Equal(t, 1, reached)
		})
	}
}

type sessionTestCodec struct {
	name   string
	encode func(any) ([]byte, error)
	decode func([]byte, any) error
}

type encodedSessionStore[T any] struct {
	records *loginReplayStore[[]byte]
	codec   sessionTestCodec
}

func (s *encodedSessionStore[T]) Create(value T) (string, error) {
	data, err := s.codec.encode(value)
	if err != nil {
		return "", err
	}
	return s.records.Create(data)
}

func (s *encodedSessionStore[T]) Get(token string) (*T, bool) {
	data, ok := s.records.Get(token)
	return s.decode(data, ok)
}

func (s *encodedSessionStore[T]) Consume(token string) (*T, bool) {
	data, ok := s.records.Consume(token)
	return s.decode(data, ok)
}

func (s *encodedSessionStore[T]) decode(data *[]byte, ok bool) (*T, bool) {
	if !ok || data == nil {
		return nil, false
	}
	var value T
	if err := s.codec.decode(*data, &value); err != nil {
		return nil, false
	}
	return &value, true
}

func (s *encodedSessionStore[T]) Delete(token string) {
	s.records.Delete(token)
}

type encodedUserSessionStore struct {
	encodedSessionStore[UserSessionData]
}

func (s *encodedUserSessionStore) Access(token string, mode SessionAccessMode, policy SessionPolicy) (SessionAccessResult, bool, error) {
	value, ok := s.Get(token)
	if !ok || value == nil {
		return SessionAccessResult{}, false, nil
	}
	res, valid := EvaluateSessionAccess(*value, time.Now(), mode, policy, true, time.Time{})
	return res, valid, nil
}

func (s *encodedUserSessionStore) Revoke(token string) error {
	s.Delete(token)
	return nil
}
