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
	withSession := func(fn func(*UserSessionData)) func(*SessionAccessResult) {
		return func(r *SessionAccessResult) { fn(&r.Session) }
	}
	for _, tt := range []struct {
		name   string
		mode   SessionAccessMode
		mutate func(*SessionAccessResult)
	}{
		{name: "zero outcome", mutate: func(r *SessionAccessResult) { r.Outcome = 0 }},
		{name: "legacy v1 purpose", mutate: withSession(func(s *UserSessionData) { s.Purpose = "passkey:user-session:v1" })},
		{name: "wrong purpose", mutate: withSession(func(s *UserSessionData) { s.Purpose = "passkey:login:v1" })},
		{name: "unknown version", mutate: withSession(func(s *UserSessionData) { s.Purpose = "passkey:user-session:v3" })},
		{name: "missing purpose", mutate: withSession(func(s *UserSessionData) { s.Purpose = "" })},
		{name: "empty identity", mutate: withSession(func(s *UserSessionData) { s.UserID = nil })},
		{name: "missing created timestamp", mutate: withSession(func(s *UserSessionData) { s.CreatedAt = time.Time{} })},
		{name: "missing last active timestamp", mutate: withSession(func(s *UserSessionData) { s.LastActiveAt = time.Time{} })},
		{name: "missing idle timestamp", mutate: withSession(func(s *UserSessionData) { s.IdleExpiresAt = time.Time{} })},
		{name: "missing rotate timestamp", mutate: withSession(func(s *UserSessionData) { s.RotateAt = time.Time{} })},
		{name: "missing absolute timestamp", mutate: withSession(func(s *UserSessionData) { s.AbsoluteExpiresAt = time.Time{} })},
		{name: "idle exceeds absolute", mutate: withSession(func(s *UserSessionData) { s.IdleExpiresAt = s.AbsoluteExpiresAt.Add(time.Second) })},
		{name: "rotate before created", mutate: withSession(func(s *UserSessionData) { s.RotateAt = s.CreatedAt.Add(-time.Second) })},
		{name: "rotate exceeds idle active", mutate: withSession(func(s *UserSessionData) { s.RotateAt = s.IdleExpiresAt.Add(time.Second) })},
		{name: "rotate exceeds idle passive", mode: SessionAccessPassive, mutate: withSession(func(s *UserSessionData) { s.RotateAt = s.IdleExpiresAt.Add(time.Second) })},
		{name: "rotate exceeds absolute", mutate: withSession(func(s *UserSessionData) { s.RotateAt = s.AbsoluteExpiresAt.Add(time.Second) })},
		{name: "expired idle", mutate: withSession(func(s *UserSessionData) {
			s.LastActiveAt = now.Add(-2 * time.Second)
			s.IdleExpiresAt = now.Add(-time.Second)
			s.RotateAt = s.IdleExpiresAt
		})},
		{name: "idle deadline reached", mutate: withSession(func(s *UserSessionData) {
			s.IdleExpiresAt = now
			s.RotateAt = s.IdleExpiresAt
		})},
		{name: "expired absolute", mutate: withSession(func(s *UserSessionData) {
			s.LastActiveAt = now.Add(-2 * time.Second)
			s.AbsoluteExpiresAt = now.Add(-time.Second)
			s.IdleExpiresAt = s.AbsoluteExpiresAt
			s.RotateAt = s.AbsoluteExpiresAt
		})},
		{name: "overdue active current", mutate: withSession(func(s *UserSessionData) {
			s.LastActiveAt = now
			s.RotateAt = now
		})},
		{name: "active current overdue at request start", mutate: withSession(func(s *UserSessionData) {
			s.LastActiveAt = now.Add(-2 * time.Second)
			s.RotateAt = now.Add(-time.Second)
		})},
		{name: "current with new token", mutate: func(r *SessionAccessResult) { r.NewToken = "unexpected" }},
		{name: "current with grace deadline", mutate: func(r *SessionAccessResult) { r.GraceUntil = now.Add(time.Second) }},
		{name: "rotated on passive route", mode: SessionAccessPassive, mutate: func(r *SessionAccessResult) {
			r.Outcome = SessionAccessRotated
			r.NewToken = "next-token"
			r.GraceUntil = now.Add(time.Second)
		}},
		{name: "rotated without new token", mutate: func(r *SessionAccessResult) {
			r.Outcome = SessionAccessRotated
			r.GraceUntil = now.Add(time.Second)
		}},
		{name: "rotated to same token", mutate: func(r *SessionAccessResult) {
			r.Outcome = SessionAccessRotated
			r.NewToken = "token"
			r.GraceUntil = now.Add(time.Second)
		}},
		{name: "rotated with invalid cookie token", mutate: func(r *SessionAccessResult) {
			r.Outcome = SessionAccessRotated
			r.NewToken = "bad;token"
			r.GraceUntil = now.Add(time.Second)
		}},
		{name: "rotated without grace deadline", mutate: func(r *SessionAccessResult) {
			r.Outcome = SessionAccessRotated
			r.NewToken = "next-token"
		}},
		{name: "rotated grace not after last active", mutate: func(r *SessionAccessResult) {
			r.Outcome = SessionAccessRotated
			r.NewToken = "next-token"
			r.GraceUntil = r.Session.LastActiveAt
		}},
		{name: "rotated grace exceeds policy", mutate: func(r *SessionAccessResult) {
			r.Outcome = SessionAccessRotated
			r.NewToken = "next-token"
			r.GraceUntil = r.Session.LastActiveAt.Add(time.Minute)
		}},
		{name: "rotated grace past rotateAt", mutate: func(r *SessionAccessResult) {
			r.Outcome = SessionAccessRotated
			r.Session.RotateAt = r.Session.LastActiveAt.Add(10 * time.Second)
			r.NewToken = "next-token"
			r.GraceUntil = r.Session.LastActiveAt.Add(20 * time.Second)
		}},
		{name: "rotated rotateAt exceeds policy", mutate: func(r *SessionAccessResult) {
			r.Outcome = SessionAccessRotated
			r.Session.RotateAt = r.Session.LastActiveAt.Add(20 * time.Minute)
			r.NewToken = "next-token"
			r.GraceUntil = r.Session.LastActiveAt.Add(20 * time.Second)
		}},
		{name: "rotated rotateAt past idle", mutate: func(r *SessionAccessResult) {
			r.Outcome = SessionAccessRotated
			r.Session.IdleExpiresAt = r.Session.LastActiveAt.Add(5 * time.Minute)
			r.NewToken = "next-token"
			r.GraceUntil = r.Session.LastActiveAt.Add(20 * time.Second)
		}},
		{name: "rotated grace past absolute", mutate: func(r *SessionAccessResult) {
			r.Outcome = SessionAccessRotated
			r.NewToken = "next-token"
			r.GraceUntil = r.Session.AbsoluteExpiresAt.Add(time.Second)
		}},
		{name: "grace with new token", mutate: func(r *SessionAccessResult) {
			r.Outcome = SessionAccessGrace
			r.NewToken = "leaked"
			r.GraceUntil = now.Add(time.Second)
		}},
		{name: "grace without deadline", mutate: func(r *SessionAccessResult) {
			r.Outcome = SessionAccessGrace
		}},
		{name: "grace deadline expired", mutate: func(r *SessionAccessResult) {
			r.Outcome = SessionAccessGrace
			r.GraceUntil = now
		}},
		{name: "grace exceeds policy", mutate: func(r *SessionAccessResult) {
			r.Outcome = SessionAccessGrace
			r.GraceUntil = r.Session.LastActiveAt.Add(time.Minute)
		}},
		{name: "grace past rotateAt", mutate: func(r *SessionAccessResult) {
			r.Outcome = SessionAccessGrace
			r.Session.RotateAt = now.Add(5 * time.Second)
			r.GraceUntil = now.Add(10 * time.Second)
		}},
		{name: "grace past absolute", mutate: func(r *SessionAccessResult) {
			r.Outcome = SessionAccessGrace
			r.GraceUntil = r.Session.AbsoluteExpiresAt.Add(time.Second)
		}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			mode := tt.mode
			if mode == 0 {
				mode = SessionAccessActive
			}
			result := SessionAccessResult{
				Outcome: SessionAccessCurrent,
				Session: cloneSessionData(valid),
			}
			tt.mutate(&result)
			store := NewMockUserSessionStore(t)
			store.On("Access", "token", mode, DefaultSessionPolicy()).Return(result, true, nil).Once()
			p := &Passkey{userSessionStore: store, sessionPolicy: DefaultSessionPolicy()}
			p.setupCookieSettings()
			succeeded, reached := false, false
			mw := p.Auth
			if mode == SessionAccessPassive {
				mw = p.AuthPassive
			}
			handler := mw("user", func(http.ResponseWriter, *http.Request) {
				succeeded = true
			}, nil)(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
				reached = true
			}))
			req := httptest.NewRequest(http.MethodGet, "/private", http.NoBody)
			req.AddCookie(&http.Cookie{Name: p.cookieSettings.userSessionName, Value: "token"})
			rec := httptest.NewRecorder()
			handler.ServeHTTP(rec, req)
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
			userStore := &encodedUserSessionStore{records: records, codec: codec}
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
			authorize := func(token string) *httptest.ResponseRecorder {
				req := httptest.NewRequest(http.MethodGet, "/private", http.NoBody)
				req.AddCookie(&http.Cookie{Name: f.p.cookieSettings.userSessionName, Value: token})
				rec := httptest.NewRecorder()
				protected.ServeHTTP(rec, req)
				return rec
			}
			assert.Equal(t, http.StatusUnauthorized, authorize(loginToken).Code)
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
			var userToken string
			for _, cookie := range finish.Result().Cookies() {
				if cookie.Name == f.p.cookieSettings.userSessionName {
					userToken = cookie.Value
				}
			}
			require.NotEmpty(t, userToken)
			assert.Equal(t, http.StatusNoContent, authorize(userToken).Code)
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
	records *loginReplayStore[[]byte]
	codec   sessionTestCodec
}

func (s *encodedUserSessionStore) Create(value UserSessionData) (string, error) {
	data, err := s.codec.encode(value)
	if err != nil {
		return "", err
	}
	return s.records.Create(data)
}

func (s *encodedUserSessionStore) Access(token string, mode SessionAccessMode, policy SessionPolicy) (SessionAccessResult, bool, error) {
	raw, ok := s.records.Get(token)
	if !ok || raw == nil {
		return SessionAccessResult{}, false, nil
	}
	var value UserSessionData
	if err := s.codec.decode(*raw, &value); err != nil {
		return SessionAccessResult{}, false, nil //nolint:nilerr // undecodable record behaves as missing session in test adapter
	}
	eval, valid := EvaluateSessionAccess(value, time.Now(), mode, policy, true, time.Time{})
	if !valid {
		return SessionAccessResult{}, false, nil
	}
	return SessionAccessResult{Outcome: eval.Outcome, Session: eval.Session}, true, nil
}

func (s *encodedUserSessionStore) Revoke(token string) error {
	s.records.Delete(token)
	return nil
}
