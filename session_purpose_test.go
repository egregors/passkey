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
	for _, tt := range []struct {
		name   string
		mode   SessionAccessMode
		result SessionAccessResult
	}{
		{"zero outcome", SessionAccessActive, SessionAccessResult{Session: valid}},
		{"legacy v1 purpose", SessionAccessActive, SessionAccessResult{Outcome: SessionAccessCurrent, Session: func() UserSessionData { s := valid; s.Purpose = "passkey:user-session:v1"; return s }()}},
		{"wrong purpose", SessionAccessActive, SessionAccessResult{Outcome: SessionAccessCurrent, Session: func() UserSessionData { s := valid; s.Purpose = "passkey:login:v1"; return s }()}},
		{"unknown version", SessionAccessActive, SessionAccessResult{Outcome: SessionAccessCurrent, Session: func() UserSessionData { s := valid; s.Purpose = "passkey:user-session:v3"; return s }()}},
		{"missing purpose", SessionAccessActive, SessionAccessResult{Outcome: SessionAccessCurrent, Session: func() UserSessionData { s := valid; s.Purpose = ""; return s }()}},
		{"empty identity", SessionAccessActive, SessionAccessResult{Outcome: SessionAccessCurrent, Session: func() UserSessionData { s := valid; s.UserID = nil; return s }()}},
		{"missing created timestamp", SessionAccessActive, SessionAccessResult{Outcome: SessionAccessCurrent, Session: func() UserSessionData { s := valid; s.CreatedAt = time.Time{}; return s }()}},
		{"missing last active timestamp", SessionAccessActive, SessionAccessResult{Outcome: SessionAccessCurrent, Session: func() UserSessionData { s := valid; s.LastActiveAt = time.Time{}; return s }()}},
		{"missing idle timestamp", SessionAccessActive, SessionAccessResult{Outcome: SessionAccessCurrent, Session: func() UserSessionData { s := valid; s.IdleExpiresAt = time.Time{}; return s }()}},
		{"missing rotate timestamp", SessionAccessActive, SessionAccessResult{Outcome: SessionAccessCurrent, Session: func() UserSessionData { s := valid; s.RotateAt = time.Time{}; return s }()}},
		{"missing absolute timestamp", SessionAccessActive, SessionAccessResult{Outcome: SessionAccessCurrent, Session: func() UserSessionData { s := valid; s.AbsoluteExpiresAt = time.Time{}; return s }()}},
		{"idle exceeds absolute", SessionAccessActive, SessionAccessResult{Outcome: SessionAccessCurrent, Session: func() UserSessionData { s := valid; s.IdleExpiresAt = s.AbsoluteExpiresAt.Add(time.Second); return s }()}},
		{"rotate before created", SessionAccessActive, SessionAccessResult{Outcome: SessionAccessCurrent, Session: func() UserSessionData { s := valid; s.RotateAt = s.CreatedAt.Add(-time.Second); return s }()}},
		{"rotate exceeds absolute", SessionAccessActive, SessionAccessResult{Outcome: SessionAccessCurrent, Session: func() UserSessionData { s := valid; s.RotateAt = s.AbsoluteExpiresAt.Add(time.Second); return s }()}},
		{"expired idle", SessionAccessActive, SessionAccessResult{Outcome: SessionAccessCurrent, Session: func() UserSessionData { s := valid; s.IdleExpiresAt = now.Add(-time.Second); return s }()}},
		{"idle deadline reached", SessionAccessActive, SessionAccessResult{Outcome: SessionAccessCurrent, Session: func() UserSessionData { s := valid; s.IdleExpiresAt = now; return s }()}},
		{"expired absolute", SessionAccessActive, SessionAccessResult{Outcome: SessionAccessCurrent, Session: func() UserSessionData {
			s := valid
			s.AbsoluteExpiresAt = now.Add(-time.Second)
			s.IdleExpiresAt = s.AbsoluteExpiresAt
			s.RotateAt = s.AbsoluteExpiresAt
			return s
		}()}},
		{"overdue active current", SessionAccessActive, SessionAccessResult{Outcome: SessionAccessCurrent, Session: func() UserSessionData { s := valid; s.LastActiveAt = now; s.RotateAt = now; return s }()}},
		{"active current overdue at request start", SessionAccessActive, SessionAccessResult{Outcome: SessionAccessCurrent, Session: func() UserSessionData {
			s := valid
			s.LastActiveAt = now.Add(-2 * time.Second)
			s.RotateAt = now.Add(-time.Second)
			return s
		}()}},
		{"current with new token", SessionAccessActive, SessionAccessResult{Outcome: SessionAccessCurrent, Session: valid, NewToken: "unexpected"}},
		{"current with grace deadline", SessionAccessActive, SessionAccessResult{Outcome: SessionAccessCurrent, Session: valid, GraceUntil: now.Add(time.Second)}},
		{"rotated on passive route", SessionAccessPassive, SessionAccessResult{Outcome: SessionAccessRotated, Session: valid, NewToken: "next-token", GraceUntil: now.Add(time.Second)}},
		{"rotated without new token", SessionAccessActive, SessionAccessResult{Outcome: SessionAccessRotated, Session: valid, GraceUntil: now.Add(time.Second)}},
		{"rotated to same token", SessionAccessActive, SessionAccessResult{Outcome: SessionAccessRotated, Session: valid, NewToken: "token", GraceUntil: now.Add(time.Second)}},
		{"rotated with invalid cookie token", SessionAccessActive, SessionAccessResult{Outcome: SessionAccessRotated, Session: valid, NewToken: "bad;token", GraceUntil: now.Add(time.Second)}},
		{"rotated without grace deadline", SessionAccessActive, SessionAccessResult{Outcome: SessionAccessRotated, Session: valid, NewToken: "next-token"}},
		{"rotated grace not after last active", SessionAccessActive, SessionAccessResult{Outcome: SessionAccessRotated, Session: valid, NewToken: "next-token", GraceUntil: valid.LastActiveAt}},
		{"rotated grace exceeds policy", SessionAccessActive, SessionAccessResult{Outcome: SessionAccessRotated, Session: valid, NewToken: "next-token", GraceUntil: valid.LastActiveAt.Add(time.Minute)}},
		{"rotated grace past rotateAt", SessionAccessActive, SessionAccessResult{Outcome: SessionAccessRotated, Session: func() UserSessionData { s := valid; s.RotateAt = s.LastActiveAt.Add(10 * time.Second); return s }(), NewToken: "next-token", GraceUntil: valid.LastActiveAt.Add(20 * time.Second)}},
		{"rotated rotateAt exceeds policy", SessionAccessActive, SessionAccessResult{Outcome: SessionAccessRotated, Session: func() UserSessionData { s := valid; s.RotateAt = s.LastActiveAt.Add(20 * time.Minute); return s }(), NewToken: "next-token", GraceUntil: valid.LastActiveAt.Add(20 * time.Second)}},
		{"rotated rotateAt past idle", SessionAccessActive, SessionAccessResult{Outcome: SessionAccessRotated, Session: func() UserSessionData { s := valid; s.IdleExpiresAt = s.LastActiveAt.Add(5 * time.Minute); return s }(), NewToken: "next-token", GraceUntil: valid.LastActiveAt.Add(20 * time.Second)}},
		{"rotated grace past absolute", SessionAccessActive, SessionAccessResult{Outcome: SessionAccessRotated, Session: valid, NewToken: "next-token", GraceUntil: valid.AbsoluteExpiresAt.Add(time.Second)}},
		{"grace with new token", SessionAccessActive, SessionAccessResult{Outcome: SessionAccessGrace, Session: valid, NewToken: "leaked", GraceUntil: now.Add(time.Second)}},
		{"grace without deadline", SessionAccessActive, SessionAccessResult{Outcome: SessionAccessGrace, Session: valid}},
		{"grace deadline expired", SessionAccessActive, SessionAccessResult{Outcome: SessionAccessGrace, Session: valid, GraceUntil: now}},
		{"grace exceeds policy", SessionAccessActive, SessionAccessResult{Outcome: SessionAccessGrace, Session: valid, GraceUntil: valid.LastActiveAt.Add(time.Minute)}},
		{"grace past rotateAt", SessionAccessActive, SessionAccessResult{Outcome: SessionAccessGrace, Session: func() UserSessionData { s := valid; s.RotateAt = now.Add(5 * time.Second); return s }(), GraceUntil: now.Add(10 * time.Second)}},
		{"grace past absolute", SessionAccessActive, SessionAccessResult{Outcome: SessionAccessGrace, Session: valid, GraceUntil: valid.AbsoluteExpiresAt.Add(time.Second)}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			store := NewMockUserSessionStore(t)
			store.On("Access", "token", tt.mode, DefaultSessionPolicy()).Return(tt.result, true, nil).Once()
			p := &Passkey{userSessionStore: store, sessionPolicy: DefaultSessionPolicy()}
			p.setupCookieSettings()
			succeeded, reached := false, false
			mw := p.Auth
			if tt.mode == SessionAccessPassive {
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
