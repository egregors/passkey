package passkey

import (
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"
)

func TestEvaluateSessionAccessBoundaries(t *testing.T) {
	policy := DefaultSessionPolicy()
	start := time.Date(2026, 1, 1, 9, 0, 0, 0, time.UTC)
	id := []byte("alice")
	s, err := NewUserSession(id, start, policy)
	require.NoError(t, err)
	id[0] = 'x'
	assert.Equal(t, []byte("alice"), s.UserID)

	mustEval := func(cur UserSessionData, at time.Time, mode SessionAccessMode, pol SessionPolicy) SessionAccessResult {
		t.Helper()
		res, ok := EvaluateSessionAccess(cur, at, mode, pol, true, time.Time{})
		require.True(t, ok)
		return res
	}

	// Touch before rotation extends idle without postponing rotation; detached identity.
	beforeRot := start.Add(15*time.Minute - time.Nanosecond)
	res := mustEval(s, beforeRot, SessionAccessActive, policy)
	assert.Equal(t, SessionAccessCurrent, res.Outcome)
	assert.Equal(t, beforeRot.Add(30*time.Minute), res.Session.IdleExpiresAt)
	assert.Equal(t, s.RotateAt, res.Session.RotateAt)
	res.Session.UserID[0] = 'z'
	assert.Equal(t, []byte("alice"), s.UserID)

	// Rotation triggers at equality, +1ns, and late; next interval starts from actual time.
	for _, offset := range []time.Duration{15 * time.Minute, 15*time.Minute + time.Nanosecond, 25 * time.Minute} {
		at := start.Add(offset)
		res = mustEval(s, at, SessionAccessActive, policy)
		assert.Equal(t, SessionAccessRotated, res.Outcome)
		assert.Equal(t, at.Add(15*time.Minute), res.Session.RotateAt)
		assert.Equal(t, at.Add(30*time.Second), res.GraceUntil)
	}

	// Grace works 1ns before expiry without mutation (active or passive) and fails at equality.
	rot := mustEval(s, start.Add(15*time.Minute), SessionAccessActive, policy)
	for _, tc := range []struct {
		at   time.Time
		mode SessionAccessMode
		want bool
	}{
		{rot.GraceUntil.Add(-time.Nanosecond), SessionAccessActive, true},
		{rot.GraceUntil.Add(-time.Nanosecond), SessionAccessPassive, true},
		{rot.GraceUntil, SessionAccessActive, false},
		{rot.GraceUntil, SessionAccessPassive, false},
		{rot.GraceUntil.Add(time.Nanosecond), SessionAccessActive, false},
	} {
		got, valid := EvaluateSessionAccess(rot.Session, tc.at, tc.mode, policy, false, rot.GraceUntil)
		assert.Equal(t, tc.want, valid)
		if valid {
			assert.Equal(t, SessionAccessResult{Outcome: SessionAccessGrace, Session: rot.Session, GraceUntil: rot.GraceUntil}, got)
		}
	}

	// Idle and absolute boundaries: expiry wins at equality even when rotation is due.
	for _, tc := range []struct {
		at   time.Time
		want bool
	}{
		{s.IdleExpiresAt.Add(-time.Nanosecond), true},
		{s.IdleExpiresAt, false},
		{s.IdleExpiresAt.Add(time.Nanosecond), false},
	} {
		got, valid := EvaluateSessionAccess(s, tc.at, SessionAccessActive, policy, true, time.Time{})
		assert.Equal(t, tc.want, valid)
		if valid {
			assert.Equal(t, SessionAccessRotated, got.Outcome)
		}
	}
	nearAbs := s
	nearAbs.LastActiveAt, nearAbs.IdleExpiresAt, nearAbs.RotateAt = s.AbsoluteExpiresAt.Add(-10*time.Minute), s.AbsoluteExpiresAt, s.AbsoluteExpiresAt.Add(-5*time.Minute)
	got := mustEval(nearAbs, s.AbsoluteExpiresAt.Add(-time.Nanosecond), SessionAccessActive, policy)
	assert.Equal(t, s.AbsoluteExpiresAt, got.Session.IdleExpiresAt)
	assert.Equal(t, s.AbsoluteExpiresAt, got.Session.RotateAt)
	assert.Equal(t, s.AbsoluteExpiresAt, got.GraceUntil)
	require.NoError(t, got.Session.Validate(s.AbsoluteExpiresAt.Add(-time.Nanosecond)))
	for _, at := range []time.Time{s.AbsoluteExpiresAt, s.AbsoluteExpiresAt.Add(time.Nanosecond)} {
		_, valid := EvaluateSessionAccess(nearAbs, at, SessionAccessActive, policy, true, time.Time{})
		assert.False(t, valid)
	}

	// Repeated touches never postpone rotation.
	cur := s
	for i := 1; i <= 14; i++ {
		next := mustEval(cur, start.Add(time.Duration(i)*time.Minute), SessionAccessActive, policy)
		assert.Equal(t, SessionAccessCurrent, next.Outcome)
		assert.Equal(t, start.Add(15*time.Minute), next.Session.RotateAt)
		cur = next.Session
	}

	// Invalid inputs and IdleExpiresAt < RotateAt < AbsoluteExpiresAt fail closed.
	_, err = NewUserSession(nil, start, policy)
	require.Error(t, err)
	bad := cloneSessionData(s)
	bad.IdleExpiresAt, bad.RotateAt = start.Add(10*time.Minute), start.Add(15*time.Minute)
	require.Error(t, bad.Validate(start))
	for _, tc := range []struct {
		sess      UserSessionData
		mode      SessionAccessMode
		pol       SessionPolicy
		isCurrent bool
	}{
		{s, 0, policy, true},
		{s, SessionAccessActive, SessionPolicy{}, true},
		{bad, SessionAccessActive, policy, true},
		{bad, SessionAccessPassive, policy, true},
		{bad, SessionAccessPassive, policy, false},
	} {
		_, ok := EvaluateSessionAccess(tc.sess, start, tc.mode, tc.pol, tc.isCurrent, start.Add(10*time.Second))
		assert.False(t, ok)
	}

	// Lowering IdleTimeout rotates early on active access and leaves passive unchanged.
	shrunk := SessionPolicy{GracePeriod: 10 * time.Second, RotationInterval: 5 * time.Minute, IdleTimeout: 10 * time.Minute, AbsoluteTimeout: 8 * time.Hour}
	at := start.Add(2 * time.Minute)
	assert.Equal(t, s, mustEval(s, at, SessionAccessPassive, shrunk).Session)
	aRes := mustEval(s, at, SessionAccessActive, shrunk)
	assert.Equal(t, SessionAccessRotated, aRes.Outcome)
	assert.Equal(t, at.Add(shrunk.IdleTimeout), aRes.Session.IdleExpiresAt)
	assert.Equal(t, at.Add(shrunk.RotationInterval), aRes.Session.RotateAt)
	assert.Equal(t, at.Add(shrunk.GracePeriod), aRes.GraceUntil)
	require.NoError(t, aRes.Session.Validate(at))
}

func TestSessionTimelineAndHardExpiry(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		policy := DefaultSessionPolicy()
		store := newTestUserSessionStore()
		access := func(tok string, mode SessionAccessMode) (SessionAccessResult, bool) {
			t.Helper()
			res, ok, err := store.Access(tok, mode, policy)
			require.NoError(t, err)
			return res, ok
		}
		t0 := time.Now()
		s, err := NewUserSession([]byte("alice"), t0, policy)
		require.NoError(t, err)
		tokenA, err := store.Create(s)
		require.NoError(t, err)

		time.Sleep(10 * time.Minute)
		res, ok := access(tokenA, SessionAccessActive)
		require.True(t, ok)
		assert.Equal(t, t0.Add(40*time.Minute), res.Session.IdleExpiresAt)

		time.Sleep(5 * time.Minute)
		res, ok = access(tokenA, SessionAccessPassive)
		require.True(t, ok)
		assert.Equal(t, SessionAccessCurrent, res.Outcome)
		assert.Equal(t, t0.Add(15*time.Minute), res.Session.RotateAt)

		time.Sleep(time.Minute)
		res, ok = access(tokenA, SessionAccessActive)
		require.True(t, ok)
		require.Equal(t, SessionAccessRotated, res.Outcome)
		tokenB := res.NewToken
		assert.Equal(t, t0.Add(46*time.Minute), res.Session.IdleExpiresAt)
		assert.Equal(t, t0.Add(31*time.Minute), res.Session.RotateAt)
		assert.Equal(t, t0.Add(16*time.Minute+30*time.Second), res.GraceUntil)

		time.Sleep(30*time.Second - time.Nanosecond)
		res, ok = access(tokenA, SessionAccessActive)
		require.True(t, ok)
		assert.Equal(t, SessionAccessGrace, res.Outcome)
		assert.Empty(t, res.NewToken)
		time.Sleep(time.Nanosecond)
		_, ok = access(tokenA, SessionAccessPassive)
		assert.False(t, ok)

		time.Sleep(time.Until(t0.Add(46*time.Minute - time.Nanosecond)))
		_, ok = access(tokenB, SessionAccessPassive)
		assert.True(t, ok)
		time.Sleep(time.Nanosecond)
		_, ok = access(tokenB, SessionAccessPassive)
		assert.False(t, ok)

		start2 := time.Now()
		s2, err := NewUserSession([]byte("bob"), start2, policy)
		require.NoError(t, err)
		tok, err := store.Create(s2)
		require.NoError(t, err)
		for range 47 {
			time.Sleep(10 * time.Minute)
			res, ok = access(tok, SessionAccessActive)
			require.True(t, ok)
			if res.Outcome == SessionAccessRotated {
				tok = res.NewToken
			}
		}
		time.Sleep(10 * time.Minute)
		_, ok = access(tok, SessionAccessActive)
		assert.False(t, ok)
		assert.Equal(t, start2.Add(8*time.Hour), time.Now())
	})
}

func TestEndToEndLoginRotationPassiveAndLogout(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		login := func(store *testUserSessionStore) (*loginReplayFixture, *httptest.ResponseRecorder) {
			t.Helper()
			f := newLoginReplayFixture(t)
			if store != nil {
				f.p.userSessionStore = store
			}
			f.users.On("Get", f.userID).Return(f.user, nil).Once()
			f.users.On("UpdateCredential", f.userID, mock.AnythingOfType("webauthn.Credential")).Return(nil).Once()
			rec := f.finish(f.assertion)
			require.Equal(t, http.StatusOK, rec.Code)
			return f, rec
		}

		f, loginRec := login(nil)
		cookieName := f.p.cookieSettings.userSessionName
		userCookie := findCookie(t, loginRec, cookieName)
		assert.Equal(t, "no-store", loginRec.Result().Header.Get("Cache-Control"))
		assert.Zero(t, userCookie.MaxAge)
		assert.True(t, userCookie.Expires.IsZero())
		assert.True(t, userCookie.Secure && userCookie.HttpOnly)
		assert.Equal(t, http.SameSiteLaxMode, userCookie.SameSite)
		assert.Equal(t, "/", userCookie.Path)
		tokenA := userCookie.Value

		_, loginRec2 := login(f.authSessions)
		otherToken := findCookie(t, loginRec2, cookieName).Value

		key := AuthUserIDKey("user")
		checkUID := func(_ http.ResponseWriter, r *http.Request) {
			uid, ok := UserIDFromCtx(r.Context(), key)
			assert.True(t, ok)
			assert.Equal(t, f.userID, uid)
		}
		active := f.p.Auth(key, func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Add("Set-Cookie", "unrelated=1; Path=/")
			w.WriteHeader(http.StatusAccepted)
		}, nil)(http.HandlerFunc(checkUID))
		passive := f.p.AuthPassive(key, nil, nil)(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			checkUID(w, r)
			w.WriteHeader(http.StatusOK)
		}))

		// Passive ignores client hints attempting to select active mode.
		time.Sleep(10 * time.Minute)
		rec := serveWithCookie(passive, cookieName, tokenA, func(r *http.Request) {
			r.URL.RawQuery = "mode=active&refresh=1"
			r.Header.Set("X-Session-Mode", "active")
		})
		require.Equal(t, http.StatusOK, rec.Code)
		assert.Empty(t, rec.Result().Cookies())
		snap, ok := f.authSessions.snapshot(tokenA)
		require.True(t, ok)
		assert.Equal(t, snap.CreatedAt.Add(30*time.Minute), snap.IdleExpiresAt)

		// Rotation emits cookie and no-store before onSuccess commits headers.
		time.Sleep(5 * time.Minute)
		rec = serveWithCookie(active, cookieName, tokenA, nil)
		require.Equal(t, http.StatusAccepted, rec.Code)
		assert.Equal(t, "no-store", rec.Result().Header.Get("Cache-Control"))
		require.Len(t, rec.Result().Cookies(), 2)
		rotated := findCookie(t, rec, cookieName)
		assert.NotEqual(t, tokenA, rotated.Value)
		assert.Zero(t, rotated.MaxAge)
		assert.True(t, rotated.Expires.IsZero())
		assert.Equal(t, "1", findCookie(t, rec, "unrelated").Value)
		tokenB := rotated.Value

		// Downstream error does not undo active touch or emit a session cookie.
		time.Sleep(5 * time.Minute)
		failing := f.p.Auth(key, nil, nil)(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(http.StatusInternalServerError)
		}))
		errRec := serveWithCookie(failing, cookieName, tokenB, nil)
		require.Equal(t, http.StatusInternalServerError, errRec.Code)
		assert.Empty(t, errRec.Result().Cookies())
		snap, ok = f.authSessions.snapshot(tokenB)
		require.True(t, ok)
		assert.Equal(t, time.Now().Add(30*time.Minute), snap.IdleExpiresAt)

		// Keep second login active, advance past initial 30m idle deadline, rotate B -> C.
		otherToken = findCookie(t, serveWithCookie(active, cookieName, otherToken, nil), cookieName).Value
		time.Sleep(15 * time.Minute)
		tokenC := findCookie(t, serveWithCookie(active, cookieName, tokenB, nil), cookieName).Value

		// Logout via still-valid previous ID revokes B and C while keeping second login live.
		logoutRec := serveLogout(f.p, tokenB)
		require.Equal(t, http.StatusNoContent, logoutRec.Code)
		assert.Equal(t, -1, findCookie(t, logoutRec, cookieName).MaxAge)
		for _, tc := range []struct {
			h   http.Handler
			tok string
		}{{active, tokenB}, {active, tokenC}, {passive, tokenC}} {
			assert.Equal(t, http.StatusUnauthorized, serveWithCookie(tc.h, cookieName, tc.tok, nil).Code)
		}
		assert.Equal(t, http.StatusOK, serveWithCookie(passive, cookieName, otherToken, nil).Code)
	})
}

func TestConcurrentRotationAndOrderings(t *testing.T) {
	newDue := func(t *testing.T) (*Passkey, *testUserSessionStore, http.Handler, string) {
		t.Helper()
		p := securityPasskey(t)
		store := newTestUserSessionStore()
		p.userSessionStore = store
		s, err := NewUserSession([]byte("alice"), time.Now(), p.sessionPolicy)
		require.NoError(t, err)
		token, err := store.Create(s)
		require.NoError(t, err)
		time.Sleep(p.sessionPolicy.RotationInterval)
		return p, store, p.Auth("user", nil, nil)(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(http.StatusOK)
		})), token
	}

	t.Run("simultaneous rotation has one winner and lost response dies after grace", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			p, _, handler, tokenA := newDue(t)
			const workers = 16
			start := make(chan struct{})
			results := make(chan *httptest.ResponseRecorder, workers)
			var wg sync.WaitGroup
			for range workers {
				wg.Go(func() {
					<-start
					results <- serveWithCookie(handler, p.cookieSettings.userSessionName, tokenA, nil)
				})
			}
			close(start)
			wg.Wait()
			close(results)

			rotated := 0
			for rec := range results {
				require.Equal(t, http.StatusOK, rec.Code)
				for _, c := range rec.Result().Cookies() {
					if c.Name == p.cookieSettings.userSessionName {
						rotated++
						assert.NotEqual(t, tokenA, c.Value)
					}
				}
			}
			assert.Equal(t, 1, rotated)
			time.Sleep(p.sessionPolicy.GracePeriod)
			rec := serveWithCookie(handler, p.cookieSettings.userSessionName, tokenA, nil)
			assert.Equal(t, http.StatusUnauthorized, rec.Code)
			assert.Empty(t, rec.Result().Cookies())
		})
	})

	for _, revokeDuringHold := range []bool{false, true} {
		name := "reordered grace response before winner cookie"
		if revokeDuringHold {
			name = "logout via previous ID while winner held"
		}
		t.Run(name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				p, store, handler, tokenA := newDue(t)
				rotated, release := make(chan struct{}), make(chan struct{})
				p.userSessionStore = &interceptUserSessionStore{
					UserSessionStore: store,
					afterAccess: func(res SessionAccessResult, ok bool, err error) {
						if err == nil && ok && res.Outcome == SessionAccessRotated {
							close(rotated)
							<-release
						}
					},
				}
				winnerCh := make(chan *httptest.ResponseRecorder, 1)
				go func() { winnerCh <- serveWithCookie(handler, p.cookieSettings.userSessionName, tokenA, nil) }()
				<-rotated
				if revokeDuringHold {
					require.Equal(t, http.StatusNoContent, serveLogout(p, tokenA).Code)
				} else {
					time.Sleep(time.Second)
					before, ok := store.snapshot(tokenA)
					require.True(t, ok)
					loser := serveWithCookie(handler, p.cookieSettings.userSessionName, tokenA, nil)
					require.Equal(t, http.StatusOK, loser.Code)
					assert.Empty(t, loser.Result().Cookies())
					after, ok := store.snapshot(tokenA)
					require.True(t, ok)
					assert.Equal(t, before, after)
				}
				close(release)
				tokenB := findCookie(t, <-winnerCh, p.cookieSettings.userSessionName).Value
				want := http.StatusOK
				if revokeDuringHold {
					want = http.StatusUnauthorized
					assert.Equal(t, http.StatusUnauthorized, serveWithCookie(handler, p.cookieSettings.userSessionName, tokenA, nil).Code)
				}
				assert.Equal(t, want, serveWithCookie(handler, p.cookieSettings.userSessionName, tokenB, nil).Code)
			})
		})
	}

	t.Run("logout before due access and expired alias does not revoke current", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			p, _, handler, tokenA := newDue(t)
			require.Equal(t, http.StatusNoContent, serveLogout(p, tokenA).Code)
			rec := serveWithCookie(handler, p.cookieSettings.userSessionName, tokenA, nil)
			assert.Equal(t, http.StatusUnauthorized, rec.Code)
			assert.Empty(t, rec.Result().Cookies())

			p2, _, handler2, tokenB := newDue(t)
			current := findCookie(t, serveWithCookie(handler2, p2.cookieSettings.userSessionName, tokenB, nil), p2.cookieSettings.userSessionName).Value
			time.Sleep(p2.sessionPolicy.GracePeriod)
			require.Equal(t, http.StatusNoContent, serveLogout(p2, tokenB).Code)
			assert.Equal(t, http.StatusOK, serveWithCookie(handler2, p2.cookieSettings.userSessionName, current, nil).Code)
		})
	})
}

func TestAuthAndLogoutFailClosed(t *testing.T) {
	assertNoLeak := func(t *testing.T, logs *captureLogger, secrets ...string) {
		t.Helper()
		for _, entry := range logs.logs {
			for _, secret := range secrets {
				assert.NotContains(t, entry, secret)
			}
		}
	}

	t.Run("access and revoke errors return 500 without leaking logs", func(t *testing.T) {
		logs := &captureLogger{}
		p := securityPasskey(t, WithLogger(logs))
		store := p.userSessionStore.(*MockUserSessionStore)
		store.On("Access", "secret-token", SessionAccessActive, p.sessionPolicy).Return(SessionAccessResult{}, false, errors.New("secret db password")).Once()
		store.On("Revoke", "secret-token").Return(errors.New("secret revoke error")).Once()
		called := false
		noCall := func(http.ResponseWriter, *http.Request) { called = true }
		rec := serveWithCookie(p.Auth("user", noCall, noCall)(http.HandlerFunc(noCall)), p.cookieSettings.userSessionName, "secret-token", nil)
		assert.Equal(t, http.StatusInternalServerError, rec.Code)
		assert.JSONEq(t, `"internal server error"`, rec.Body.String())
		assert.False(t, called)
		assert.Empty(t, rec.Result().Cookies())

		logoutRec := serveLogout(p, "secret-token")
		assert.Equal(t, http.StatusInternalServerError, logoutRec.Code)
		assert.JSONEq(t, `"internal server error"`, logoutRec.Body.String())
		assert.Empty(t, logoutRec.Result().Cookies())
		assertNoLeak(t, logs, "secret db password", "secret revoke error", "secret-token")
	})

	t.Run("empty and malformed cookies rejected before store lookup", func(t *testing.T) {
		for _, bad := range []string{"", "bad value", "bad;value", "bad,value", `bad"value`, `bad\value`, "bad\x01value"} {
			assert.False(t, isValidSessionToken("__Host-pkUsid", bad), "%q", bad)
		}
		for _, value := range []string{"", "bad value", "bad,value", `bad\value`, "bad\x01value"} {
			p := securityPasskey(t)
			called := false
			noCall := func(http.ResponseWriter, *http.Request) { called = true }
			req := httptest.NewRequest(http.MethodGet, "/private", http.NoBody)
			req.Header.Set("Cookie", fmt.Sprintf("%s=%s", p.cookieSettings.userSessionName, value))
			rec := httptest.NewRecorder()
			p.Auth("user", noCall, nil)(http.HandlerFunc(noCall)).ServeHTTP(rec, req)
			assert.Equal(t, http.StatusUnauthorized, rec.Code)
			assert.False(t, called)
			assert.Empty(t, rec.Result().Cookies())
		}
	})

	t.Run("login rejects invalid token from store", func(t *testing.T) {
		for _, badToken := range []string{"", "bad;token"} {
			f := newLoginReplayFixture(t)
			store := NewMockUserSessionStore(t)
			store.On("Create", mock.AnythingOfType("UserSessionData")).Return(badToken, nil).Once()
			f.p.userSessionStore = store
			f.users.On("Get", f.userID).Return(f.user, nil).Once()
			f.users.On("UpdateCredential", f.userID, mock.AnythingOfType("webauthn.Credential")).Return(nil).Once()
			rec := f.finish(f.assertion)
			assert.Equal(t, http.StatusInternalServerError, rec.Code)
			assertLoginCookieCleared(t, f.p, rec)
			for _, c := range rec.Result().Cookies() {
				assert.NotEqual(t, f.p.cookieSettings.userSessionName, c.Name)
			}
		}
	})
}

func serveWithCookie(h http.Handler, name, value string, mutate func(*http.Request)) *httptest.ResponseRecorder {
	req := httptest.NewRequest(http.MethodGet, "/private", http.NoBody)
	req.AddCookie(&http.Cookie{Name: name, Value: value})
	if mutate != nil {
		mutate(req)
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec
}

func serveLogout(p *Passkey, token string) *httptest.ResponseRecorder {
	req := withAllowedOrigin(httptest.NewRequest(http.MethodPost, "/logout", http.NoBody))
	req.AddCookie(&http.Cookie{Name: p.cookieSettings.userSessionName, Value: token})
	rec := httptest.NewRecorder()
	p.Logout(rec, req)
	return rec
}

func findCookie(t *testing.T, rec *httptest.ResponseRecorder, name string) *http.Cookie {
	t.Helper()
	for _, c := range rec.Result().Cookies() {
		if c.Name == name {
			return c
		}
	}
	t.Fatalf("cookie %q not found in response", name)
	return nil
}

type interceptUserSessionStore struct {
	UserSessionStore
	afterAccess func(SessionAccessResult, bool, error)
}

func (s *interceptUserSessionStore) Access(token string, mode SessionAccessMode, policy SessionPolicy) (SessionAccessResult, bool, error) {
	res, ok, err := s.UserSessionStore.Access(token, mode, policy)
	if s.afterAccess != nil {
		s.afterAccess(res, ok, err)
	}
	return res, ok, err
}

type captureLogger struct {
	mu   sync.Mutex
	logs []string
}

func (l *captureLogger) record(format string, v ...any) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.logs = append(l.logs, fmt.Sprintf(format, v...))
}

func (l *captureLogger) Errorf(format string, v ...any) { l.record(format, v...) }
func (l *captureLogger) Debugf(format string, v ...any) { l.record(format, v...) }
func (l *captureLogger) Infof(format string, v ...any)  { l.record(format, v...) }
func (l *captureLogger) Warnf(format string, v ...any)  { l.record(format, v...) }
