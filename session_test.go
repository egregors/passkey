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

	t.Run("exact idle rotation grace and absolute ticks", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			start := time.Now()
			s, err := NewUserSession([]byte("alice"), start, policy)
			require.NoError(t, err)
			assert.Equal(t, userSessionPurpose, s.Purpose)
			assert.Equal(t, start.Add(30*time.Minute), s.IdleExpiresAt)
			assert.Equal(t, start.Add(15*time.Minute), s.RotateAt)
			assert.Equal(t, start.Add(8*time.Hour), s.AbsoluteExpiresAt)

			// One tick before rotation: active touches idle without postponing rotation.
			at := start.Add(15*time.Minute - time.Nanosecond)
			eval, ok := EvaluateSessionAccess(s, at, SessionAccessActive, policy, true, time.Time{})
			require.True(t, ok)
			assert.Equal(t, SessionAccessCurrent, eval.Outcome)
			assert.Equal(t, at.Add(30*time.Minute), eval.Session.IdleExpiresAt)
			assert.Equal(t, s.RotateAt, eval.Session.RotateAt)

			// Exactly at rotation: rotates and starts next interval from actual rotation time.
			at = start.Add(15 * time.Minute)
			eval, ok = EvaluateSessionAccess(s, at, SessionAccessActive, policy, true, time.Time{})
			require.True(t, ok)
			assert.Equal(t, SessionAccessRotated, eval.Outcome)
			assert.Equal(t, at.Add(15*time.Minute), eval.Session.RotateAt)
			assert.Equal(t, at.Add(30*time.Second), eval.GraceUntil)

			// One tick after rotation: also rotates from actual rotation time.
			atAfter := start.Add(15*time.Minute + time.Nanosecond)
			evalAfter, ok := EvaluateSessionAccess(s, atAfter, SessionAccessActive, policy, true, time.Time{})
			require.True(t, ok)
			assert.Equal(t, SessionAccessRotated, evalAfter.Outcome)
			assert.Equal(t, atAfter.Add(15*time.Minute), evalAfter.Session.RotateAt)
			assert.Equal(t, atAfter.Add(30*time.Second), evalAfter.GraceUntil)

			// Grace window: 1ns before works without mutation; at and after fail.
			graceUntil := eval.GraceUntil
			afterRotate := eval.Session
			for _, tc := range []struct {
				name string
				now  time.Time
				mode SessionAccessMode
				want bool
			}{
				{"active 1ns before grace end", graceUntil.Add(-time.Nanosecond), SessionAccessActive, true},
				{"passive 1ns before grace end", graceUntil.Add(-time.Nanosecond), SessionAccessPassive, true},
				{"active at grace end", graceUntil, SessionAccessActive, false},
				{"passive at grace end", graceUntil, SessionAccessPassive, false},
				{"active after grace end", graceUntil.Add(time.Nanosecond), SessionAccessActive, false},
			} {
				got, valid := EvaluateSessionAccess(afterRotate, tc.now, tc.mode, policy, false, graceUntil)
				assert.Equal(t, tc.want, valid, tc.name)
				if valid {
					assert.Equal(t, SessionAccessGrace, got.Outcome, tc.name)
					assert.Equal(t, afterRotate, got.Session, tc.name)
					assert.Equal(t, graceUntil, got.GraceUntil, tc.name)
				}
			}

			// Idle deadline: 1ns before works, equality and after fail (even with rotation due).
			for _, tc := range []struct {
				name string
				now  time.Time
				want bool
			}{
				{"1ns before idle", s.IdleExpiresAt.Add(-time.Nanosecond), true},
				{"exactly at idle", s.IdleExpiresAt, false},
				{"1ns after idle", s.IdleExpiresAt.Add(time.Nanosecond), false},
			} {
				got, valid := EvaluateSessionAccess(s, tc.now, SessionAccessActive, policy, true, time.Time{})
				assert.Equal(t, tc.want, valid, tc.name)
				if valid {
					assert.Equal(t, SessionAccessRotated, got.Outcome, tc.name)
					assert.Equal(t, tc.now.Add(15*time.Minute), got.Session.RotateAt, tc.name)
				}
			}

			// Absolute deadline: expiry wins at equality even if rotation is also due; idle clamped.
			nearAbs := s
			nearAbs.LastActiveAt = s.AbsoluteExpiresAt.Add(-10 * time.Minute)
			nearAbs.IdleExpiresAt = s.AbsoluteExpiresAt
			nearAbs.RotateAt = s.AbsoluteExpiresAt.Add(-5 * time.Minute)

			beforeAbs := s.AbsoluteExpiresAt.Add(-time.Nanosecond)
			got, valid := EvaluateSessionAccess(nearAbs, beforeAbs, SessionAccessActive, policy, true, time.Time{})
			require.True(t, valid)
			assert.Equal(t, SessionAccessRotated, got.Outcome)
			assert.Equal(t, s.AbsoluteExpiresAt, got.Session.IdleExpiresAt)
			assert.Equal(t, s.AbsoluteExpiresAt, got.Session.RotateAt)
			assert.Equal(t, s.AbsoluteExpiresAt, got.GraceUntil)

			_, valid = EvaluateSessionAccess(nearAbs, s.AbsoluteExpiresAt, SessionAccessActive, policy, true, time.Time{})
			assert.False(t, valid)
			_, valid = EvaluateSessionAccess(nearAbs, s.AbsoluteExpiresAt.Add(time.Nanosecond), SessionAccessActive, policy, true, time.Time{})
			assert.False(t, valid)
		})
	})

	t.Run("issue timeline example and hard expiry despite activity", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			store := newTestUserSessionStore()
			t0 := time.Now()
			s, err := NewUserSession([]byte("alice"), t0, policy)
			require.NoError(t, err)
			tokenA, err := store.Create(s)
			require.NoError(t, err)

			// 09:10 active: idle moves to 09:40, rotation stays at 09:15.
			time.Sleep(10 * time.Minute)
			res, ok, err := store.Access(tokenA, SessionAccessActive, policy)
			require.NoError(t, err)
			require.True(t, ok)
			assert.Equal(t, SessionAccessCurrent, res.Outcome)
			assert.Equal(t, t0.Add(40*time.Minute), res.Session.IdleExpiresAt)
			assert.Equal(t, t0.Add(15*time.Minute), res.Session.RotateAt)

			// 09:15 passive: rotation is due, but passive changes nothing.
			time.Sleep(5 * time.Minute)
			res, ok, err = store.Access(tokenA, SessionAccessPassive, policy)
			require.NoError(t, err)
			require.True(t, ok)
			assert.Equal(t, SessionAccessCurrent, res.Outcome)
			assert.Empty(t, res.NewToken)
			assert.Equal(t, t0.Add(40*time.Minute), res.Session.IdleExpiresAt)
			assert.Equal(t, t0.Add(15*time.Minute), res.Session.RotateAt)

			// 09:16 active: rotates A -> B, idle 09:46, next rotation 09:31.
			time.Sleep(time.Minute)
			res, ok, err = store.Access(tokenA, SessionAccessActive, policy)
			require.NoError(t, err)
			require.True(t, ok)
			require.Equal(t, SessionAccessRotated, res.Outcome)
			tokenB := res.NewToken
			require.NotEmpty(t, tokenB)
			require.NotEqual(t, tokenA, tokenB)
			assert.Equal(t, t0.Add(46*time.Minute), res.Session.IdleExpiresAt)
			assert.Equal(t, t0.Add(31*time.Minute), res.Session.RotateAt)
			assert.Equal(t, t0.Add(16*time.Minute+30*time.Second), res.GraceUntil)

			// 09:16:29.999999999: A still authenticates without side effects even in active mode.
			time.Sleep(30*time.Second - time.Nanosecond)
			res, ok, err = store.Access(tokenA, SessionAccessActive, policy)
			require.NoError(t, err)
			require.True(t, ok)
			assert.Equal(t, SessionAccessGrace, res.Outcome)
			assert.Empty(t, res.NewToken)
			assert.Equal(t, t0.Add(46*time.Minute), res.Session.IdleExpiresAt)

			// 09:16:30: A stops working.
			time.Sleep(time.Nanosecond)
			_, ok, err = store.Access(tokenA, SessionAccessPassive, policy)
			require.NoError(t, err)
			assert.False(t, ok)

			// Polling only thereafter: B fails at 09:46.
			time.Sleep(time.Until(t0.Add(46*time.Minute - time.Nanosecond)))
			res, ok, err = store.Access(tokenB, SessionAccessPassive, policy)
			require.NoError(t, err)
			require.True(t, ok)
			assert.Equal(t, SessionAccessCurrent, res.Outcome)

			time.Sleep(time.Nanosecond)
			_, ok, err = store.Access(tokenB, SessionAccessPassive, policy)
			require.NoError(t, err)
			assert.False(t, ok)

			// Continuous active use expires at absolute deadline (8h).
			start2 := time.Now()
			s2, err := NewUserSession([]byte("bob"), start2, policy)
			require.NoError(t, err)
			tok, err := store.Create(s2)
			require.NoError(t, err)
			for range 47 {
				time.Sleep(10 * time.Minute)
				res, ok, err = store.Access(tok, SessionAccessActive, policy)
				require.NoError(t, err)
				require.True(t, ok)
				if res.Outcome == SessionAccessRotated {
					tok = res.NewToken
				}
			}
			time.Sleep(10 * time.Minute)
			_, ok, err = store.Access(tok, SessionAccessActive, policy)
			require.NoError(t, err)
			assert.False(t, ok)
			assert.Equal(t, start2.Add(8*time.Hour), time.Now())
		})
	})

	t.Run("repeated touches do not postpone rotation and detached identity", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			id := []byte("alice")
			start := time.Now()
			s, err := NewUserSession(id, start, policy)
			require.NoError(t, err)
			id[0] = 'x'
			assert.Equal(t, []byte("alice"), s.UserID)

			for i := 1; i <= 14; i++ {
				eval, ok := EvaluateSessionAccess(s, start.Add(time.Duration(i)*time.Minute), SessionAccessActive, policy, true, time.Time{})
				require.True(t, ok)
				assert.Equal(t, SessionAccessCurrent, eval.Outcome)
				assert.Equal(t, start.Add(15*time.Minute), eval.Session.RotateAt)
				next := eval.Session
				mutated := append([]byte(nil), eval.Session.UserID...)
				eval.Session.UserID[0] = 'z'
				assert.Equal(t, []byte("alice"), s.UserID)
				next.UserID = mutated
				s = next
			}
			// Delayed rotation at 25m has no catch-up loop: next rotation is 25m + 15m = 40m.
			eval, ok := EvaluateSessionAccess(s, start.Add(25*time.Minute), SessionAccessActive, policy, true, time.Time{})
			require.True(t, ok)
			assert.Equal(t, SessionAccessRotated, eval.Outcome)
			assert.Equal(t, start.Add(40*time.Minute), eval.Session.RotateAt)
		})
	})

	t.Run("invalid mode and policy rejected", func(t *testing.T) {
		now := time.Now()
		s, err := NewUserSession([]byte("alice"), now, policy)
		require.NoError(t, err)
		_, ok := EvaluateSessionAccess(s, now, 0, policy, true, time.Time{})
		assert.False(t, ok)
		_, ok = EvaluateSessionAccess(s, now, SessionAccessActive, SessionPolicy{}, true, time.Time{})
		assert.False(t, ok)
		_, err = NewUserSession(nil, now, policy)
		require.Error(t, err)
	})

	t.Run("inconsistent RotateAt after IdleExpiresAt rejected and policy shrink rotates early", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			start := time.Now()
			s, err := NewUserSession([]byte("alice"), start, policy)
			require.NoError(t, err)

			// IdleExpiresAt < RotateAt < AbsoluteExpiresAt is rejected for active, passive, and grace.
			bad := cloneSessionData(s)
			bad.IdleExpiresAt = start.Add(10 * time.Minute)
			bad.RotateAt = start.Add(15 * time.Minute)
			require.Error(t, bad.Validate(start))
			_, ok := EvaluateSessionAccess(bad, start, SessionAccessActive, policy, true, time.Time{})
			assert.False(t, ok)
			_, ok = EvaluateSessionAccess(bad, start, SessionAccessPassive, policy, true, time.Time{})
			assert.False(t, ok)
			_, ok = EvaluateSessionAccess(bad, start, SessionAccessPassive, policy, false, start.Add(10*time.Second))
			assert.False(t, ok)

			// Equality at the absolute cap remains valid.
			capped := cloneSessionData(s)
			capped.LastActiveAt = capped.AbsoluteExpiresAt.Add(-time.Minute)
			capped.IdleExpiresAt = capped.AbsoluteExpiresAt
			capped.RotateAt = capped.AbsoluteExpiresAt
			require.NoError(t, capped.Validate(capped.LastActiveAt))

			// Lowering IdleTimeout across a restart triggers early rotation on active access
			// while passive access leaves the record unchanged.
			shrunk := SessionPolicy{
				GracePeriod:      10 * time.Second,
				RotationInterval: 5 * time.Minute,
				IdleTimeout:      10 * time.Minute,
				AbsoluteTimeout:  8 * time.Hour,
			}
			at := start.Add(2 * time.Minute)
			passiveEval, ok := EvaluateSessionAccess(s, at, SessionAccessPassive, shrunk, true, time.Time{})
			require.True(t, ok)
			assert.Equal(t, SessionAccessCurrent, passiveEval.Outcome)
			assert.Equal(t, s.RotateAt, passiveEval.Session.RotateAt)
			assert.Equal(t, s.IdleExpiresAt, passiveEval.Session.IdleExpiresAt)

			activeEval, ok := EvaluateSessionAccess(s, at, SessionAccessActive, shrunk, true, time.Time{})
			require.True(t, ok)
			assert.Equal(t, SessionAccessRotated, activeEval.Outcome)
			assert.Equal(t, at.Add(shrunk.IdleTimeout), activeEval.Session.IdleExpiresAt)
			assert.Equal(t, at.Add(shrunk.RotationInterval), activeEval.Session.RotateAt)
			require.NoError(t, activeEval.Session.Validate(at))
		})
	})
}

func TestEndToEndLoginRotationPassiveAndLogout(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		f := newLoginReplayFixture(t)
		f.users.On("Get", f.userID).Return(f.user, nil).Once()
		f.users.On("UpdateCredential", f.userID, mock.AnythingOfType("webauthn.Credential")).Return(nil).Once()
		loginRec := f.finish(f.assertion)
		require.Equal(t, http.StatusOK, loginRec.Code)

		userCookie := findCookie(t, loginRec, f.p.cookieSettings.userSessionName)
		assert.Equal(t, "no-store", loginRec.Header().Get("Cache-Control"))
		assert.Zero(t, userCookie.MaxAge)
		assert.True(t, userCookie.Expires.IsZero())
		assert.True(t, userCookie.Secure)
		assert.True(t, userCookie.HttpOnly)
		assert.Equal(t, http.SameSiteLaxMode, userCookie.SameSite)
		assert.Equal(t, "/", userCookie.Path)
		tokenA := userCookie.Value

		// Independent second login via full finishLogin stays valid after the first logs out.
		f2 := newLoginReplayFixture(t)
		f2.p.userSessionStore = f.authSessions
		f2.users.On("Get", f2.userID).Return(f2.user, nil).Once()
		f2.users.On("UpdateCredential", f2.userID, mock.AnythingOfType("webauthn.Credential")).Return(nil).Once()
		loginRec2 := f2.finish(f2.assertion)
		require.Equal(t, http.StatusOK, loginRec2.Code)
		otherToken := findCookie(t, loginRec2, f2.p.cookieSettings.userSessionName).Value

		key := AuthUserIDKey("user")
		active := f.p.Auth(key, func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Add("Set-Cookie", "unrelated=1; Path=/")
			w.WriteHeader(http.StatusAccepted)
		}, nil)(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			uid, ok := UserIDFromCtx(r.Context(), key)
			assert.True(t, ok)
			assert.Equal(t, f.userID, uid)
		}))
		passive := f.p.AuthPassive(key, nil, nil)(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			uid, ok := UserIDFromCtx(r.Context(), key)
			assert.True(t, ok)
			assert.Equal(t, f.userID, uid)
			w.WriteHeader(http.StatusOK)
		}))

		call := func(h http.Handler, token string, mutate func(*http.Request)) *httptest.ResponseRecorder {
			req := httptest.NewRequest(http.MethodGet, "/resource", http.NoBody)
			req.AddCookie(&http.Cookie{Name: f.p.cookieSettings.userSessionName, Value: token})
			if mutate != nil {
				mutate(req)
			}
			rec := httptest.NewRecorder()
			h.ServeHTTP(rec, req)
			return rec
		}

		// Passive route ignores client headers/query attempting to opt into active mode.
		time.Sleep(10 * time.Minute)
		rec := call(passive, tokenA, func(r *http.Request) {
			r.URL.RawQuery = "mode=active&refresh=1"
			r.Header.Set("X-Session-Mode", "active")
		})
		require.Equal(t, http.StatusOK, rec.Code)
		assert.Empty(t, rec.Result().Cookies())
		snap, ok := f.authSessions.snapshot(tokenA)
		require.True(t, ok)
		assert.Equal(t, snap.CreatedAt.Add(30*time.Minute), snap.IdleExpiresAt)

		// Active route emits rotated cookie and Cache-Control: no-store even when onSuccess commits headers.
		time.Sleep(5 * time.Minute)
		rec = call(active, tokenA, nil)
		require.Equal(t, http.StatusAccepted, rec.Code)
		assert.Equal(t, "no-store", rec.Header().Get("Cache-Control"))
		cookies := rec.Result().Cookies()
		require.Len(t, cookies, 2)
		rotated := findCookie(t, rec, f.p.cookieSettings.userSessionName)
		assert.NotEqual(t, tokenA, rotated.Value)
		assert.Zero(t, rotated.MaxAge)
		assert.True(t, rotated.Expires.IsZero())
		assert.Equal(t, "1", findCookie(t, rec, "unrelated").Value)
		tokenB := rotated.Value

		// Downstream handler error does not undo recorded active touch.
		time.Sleep(5 * time.Minute)
		failing := f.p.Auth(key, nil, nil)(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(http.StatusInternalServerError)
		}))
		errRec := call(failing, tokenB, nil)
		require.Equal(t, http.StatusInternalServerError, errRec.Code)
		snap, ok = f.authSessions.snapshot(tokenB)
		require.True(t, ok)
		assert.Equal(t, time.Now().Add(30*time.Minute), snap.IdleExpiresAt)

		// Keep the second login active, then access beyond initial 30m idle deadline with B.
		otherRec := call(active, otherToken, nil)
		require.Equal(t, http.StatusAccepted, otherRec.Code)
		otherToken = findCookie(t, otherRec, f2.p.cookieSettings.userSessionName).Value

		time.Sleep(15 * time.Minute)
		rec = call(active, tokenB, nil)
		require.Equal(t, http.StatusAccepted, rec.Code)
		assert.NotEqual(t, tokenB, findCookie(t, rec, f.p.cookieSettings.userSessionName).Value)
		tokenC := findCookie(t, rec, f.p.cookieSettings.userSessionName).Value

		// Logout with still-valid previous ID B revokes C as well.
		logoutReq := withAllowedOrigin(httptest.NewRequest(http.MethodPost, "/logout", http.NoBody))
		logoutReq.AddCookie(&http.Cookie{Name: f.p.cookieSettings.userSessionName, Value: tokenB})
		logoutRec := httptest.NewRecorder()
		f.p.Logout(logoutRec, logoutReq)
		require.Equal(t, http.StatusNoContent, logoutRec.Code)
		assert.Equal(t, -1, findCookie(t, logoutRec, f.p.cookieSettings.userSessionName).MaxAge)

		assert.Equal(t, http.StatusUnauthorized, call(active, tokenB, nil).Code)
		assert.Equal(t, http.StatusUnauthorized, call(active, tokenC, nil).Code)
		assert.Equal(t, http.StatusUnauthorized, call(passive, tokenC, nil).Code)

		// Second login for the same user remains valid.
		assert.Equal(t, http.StatusOK, call(passive, otherToken, nil).Code)
	})
}

func TestConcurrentRotationAndGraceBehavior(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		p := securityPasskey(t)
		store := newTestUserSessionStore()
		p.userSessionStore = store

		s, err := NewUserSession([]byte("alice"), time.Now(), p.sessionPolicy)
		require.NoError(t, err)
		tokenA, err := store.Create(s)
		require.NoError(t, err)

		// Advance until rotation is due.
		time.Sleep(p.sessionPolicy.RotationInterval)

		const workers = 16
		start := make(chan struct{})
		results := make(chan *httptest.ResponseRecorder, workers)
		handler := p.Auth("user", nil, nil)(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(http.StatusOK)
		}))

		var wg sync.WaitGroup
		for range workers {
			wg.Go(func() {
				<-start
				req := httptest.NewRequest(http.MethodGet, "/private", http.NoBody)
				req.AddCookie(&http.Cookie{Name: p.cookieSettings.userSessionName, Value: tokenA})
				rec := httptest.NewRecorder()
				handler.ServeHTTP(rec, req)
				results <- rec
			})
		}
		close(start)
		wg.Wait()
		close(results)

		var rotatedToken string
		rotatedCount := 0
		for rec := range results {
			require.Equal(t, http.StatusOK, rec.Code)
			for _, c := range rec.Result().Cookies() {
				if c.Name == p.cookieSettings.userSessionName {
					rotatedCount++
					rotatedToken = c.Value
				}
			}
		}
		assert.Equal(t, 1, rotatedCount)
		require.NotEmpty(t, rotatedToken)
		require.NotEqual(t, tokenA, rotatedToken)

		// Lost rotation response: old ID dies after grace expires.
		time.Sleep(p.sessionPolicy.GracePeriod)
		req := httptest.NewRequest(http.MethodGet, "/private", http.NoBody)
		req.AddCookie(&http.Cookie{Name: p.cookieSettings.userSessionName, Value: tokenA})
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		assert.Equal(t, http.StatusUnauthorized, rec.Code)
		assert.Empty(t, rec.Result().Cookies())
	})
}

func TestReorderedResponsesAndOverlappingLogoutRotation(t *testing.T) {
	t.Run("grace response delivered before delayed winner cookie", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			p := securityPasskey(t)
			store := newTestUserSessionStore()
			winnerRotated := make(chan struct{})
			releaseWinner := make(chan struct{})
			p.userSessionStore = &interceptUserSessionStore{
				inner: store,
				afterAccess: func(res SessionAccessResult, ok bool, err error) {
					if err == nil && ok && res.Outcome == SessionAccessRotated {
						close(winnerRotated)
						<-releaseWinner
					}
				},
			}
			s, err := NewUserSession([]byte("alice"), time.Now(), p.sessionPolicy)
			require.NoError(t, err)
			tokenA, err := store.Create(s)
			require.NoError(t, err)
			time.Sleep(p.sessionPolicy.RotationInterval)

			handler := p.Auth("user", nil, nil)(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				w.WriteHeader(http.StatusOK)
			}))
			call := func(token string) *httptest.ResponseRecorder {
				req := httptest.NewRequest(http.MethodGet, "/private", http.NoBody)
				req.AddCookie(&http.Cookie{Name: p.cookieSettings.userSessionName, Value: token})
				rec := httptest.NewRecorder()
				handler.ServeHTTP(rec, req)
				return rec
			}

			winnerRecCh := make(chan *httptest.ResponseRecorder, 1)
			go func() { winnerRecCh <- call(tokenA) }()
			<-winnerRotated

			// Loser finishes and delivers response before winner's response is released.
			beforeSnap, ok := store.snapshot(tokenA)
			require.True(t, ok)
			loserRec := call(tokenA)
			require.Equal(t, http.StatusOK, loserRec.Code)
			assert.Empty(t, loserRec.Result().Cookies())
			afterSnap, ok := store.snapshot(tokenA)
			require.True(t, ok)
			assert.Equal(t, beforeSnap, afterSnap)

			close(releaseWinner)
			winnerRec := <-winnerRecCh
			require.Equal(t, http.StatusOK, winnerRec.Code)
			tokenB := findCookie(t, winnerRec, p.cookieSettings.userSessionName).Value
			assert.Equal(t, http.StatusOK, call(tokenB).Code)
		})
	})

	t.Run("rotation response held across concurrent logout via previous ID", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			p := securityPasskey(t)
			store := newTestUserSessionStore()
			rotated := make(chan struct{})
			release := make(chan struct{})
			p.userSessionStore = &interceptUserSessionStore{
				inner: store,
				afterAccess: func(res SessionAccessResult, ok bool, err error) {
					if err == nil && ok && res.Outcome == SessionAccessRotated {
						close(rotated)
						<-release
					}
				},
			}
			s, err := NewUserSession([]byte("bob"), time.Now(), p.sessionPolicy)
			require.NoError(t, err)
			tokenA, err := store.Create(s)
			require.NoError(t, err)
			time.Sleep(p.sessionPolicy.RotationInterval)

			active := p.Auth("user", nil, nil)(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				w.WriteHeader(http.StatusOK)
			}))
			call := func(token string) *httptest.ResponseRecorder {
				req := httptest.NewRequest(http.MethodGet, "/private", http.NoBody)
				req.AddCookie(&http.Cookie{Name: p.cookieSettings.userSessionName, Value: token})
				rec := httptest.NewRecorder()
				active.ServeHTTP(rec, req)
				return rec
			}

			rotRecCh := make(chan *httptest.ResponseRecorder, 1)
			go func() { rotRecCh <- call(tokenA) }()
			<-rotated

			logoutReq := withAllowedOrigin(httptest.NewRequest(http.MethodPost, "/logout", http.NoBody))
			logoutReq.AddCookie(&http.Cookie{Name: p.cookieSettings.userSessionName, Value: tokenA})
			logoutRec := httptest.NewRecorder()
			p.Logout(logoutRec, logoutReq)
			require.Equal(t, http.StatusNoContent, logoutRec.Code)

			close(release)
			lateRec := <-rotRecCh
			lateToken := findCookie(t, lateRec, p.cookieSettings.userSessionName).Value
			assert.Equal(t, http.StatusUnauthorized, call(tokenA).Code)
			assert.Equal(t, http.StatusUnauthorized, call(lateToken).Code)
		})
	})

	t.Run("overlapping logout and rotation preserve revocation invariant", func(t *testing.T) {
		for range 20 {
			p := securityPasskey(t)
			store := newTestUserSessionStore()
			p.userSessionStore = store
			s, err := NewUserSession([]byte("carol"), time.Now().Add(-p.sessionPolicy.RotationInterval), p.sessionPolicy)
			require.NoError(t, err)
			tokenA, err := store.Create(s)
			require.NoError(t, err)

			active := p.Auth("user", nil, nil)(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				w.WriteHeader(http.StatusOK)
			}))
			start := make(chan struct{})
			rotRecCh := make(chan *httptest.ResponseRecorder, 1)
			logoutRecCh := make(chan *httptest.ResponseRecorder, 1)
			go func() {
				<-start
				req := httptest.NewRequest(http.MethodGet, "/private", http.NoBody)
				req.AddCookie(&http.Cookie{Name: p.cookieSettings.userSessionName, Value: tokenA})
				rec := httptest.NewRecorder()
				active.ServeHTTP(rec, req)
				rotRecCh <- rec
			}()
			go func() {
				<-start
				req := withAllowedOrigin(httptest.NewRequest(http.MethodPost, "/logout", http.NoBody))
				req.AddCookie(&http.Cookie{Name: p.cookieSettings.userSessionName, Value: tokenA})
				rec := httptest.NewRecorder()
				p.Logout(rec, req)
				logoutRecCh <- rec
			}()
			close(start)
			rotRec := <-rotRecCh
			logoutRec := <-logoutRecCh
			require.Equal(t, http.StatusNoContent, logoutRec.Code)
			assert.Zero(t, store.count())
			for _, c := range rotRec.Result().Cookies() {
				if c.Name != p.cookieSettings.userSessionName {
					continue
				}
				req := httptest.NewRequest(http.MethodGet, "/private", http.NoBody)
				req.AddCookie(&http.Cookie{Name: p.cookieSettings.userSessionName, Value: c.Value})
				rec := httptest.NewRecorder()
				active.ServeHTTP(rec, req)
				assert.Equal(t, http.StatusUnauthorized, rec.Code)
			}
		}
	})
}

type interceptUserSessionStore struct {
	inner       UserSessionStore
	afterAccess func(SessionAccessResult, bool, error)
}

func (s *interceptUserSessionStore) Create(data UserSessionData) (string, error) {
	return s.inner.Create(data)
}

func (s *interceptUserSessionStore) Access(token string, mode SessionAccessMode, policy SessionPolicy) (SessionAccessResult, bool, error) {
	res, ok, err := s.inner.Access(token, mode, policy)
	if s.afterAccess != nil {
		s.afterAccess(res, ok, err)
	}
	return res, ok, err
}

func (s *interceptUserSessionStore) Revoke(token string) error {
	return s.inner.Revoke(token)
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

func TestLogoutRotationOrderingsAndLateCookie(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		p := securityPasskey(t)
		store := newTestUserSessionStore()
		p.userSessionStore = store

		// Order 1: logout happens before delayed rotation attempt.
		s1, err := NewUserSession([]byte("alice"), time.Now(), p.sessionPolicy)
		require.NoError(t, err)
		token1, err := store.Create(s1)
		require.NoError(t, err)
		time.Sleep(p.sessionPolicy.RotationInterval)

		logout := func(token string) *httptest.ResponseRecorder {
			req := withAllowedOrigin(httptest.NewRequest(http.MethodPost, "/logout", http.NoBody))
			req.AddCookie(&http.Cookie{Name: p.cookieSettings.userSessionName, Value: token})
			rec := httptest.NewRecorder()
			p.Logout(rec, req)
			return rec
		}
		active := p.Auth("user", nil, nil)(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(http.StatusOK)
		}))
		access := func(token string) *httptest.ResponseRecorder {
			req := httptest.NewRequest(http.MethodGet, "/private", http.NoBody)
			req.AddCookie(&http.Cookie{Name: p.cookieSettings.userSessionName, Value: token})
			rec := httptest.NewRecorder()
			active.ServeHTTP(rec, req)
			return rec
		}

		require.Equal(t, http.StatusNoContent, logout(token1).Code)
		rec := access(token1)
		assert.Equal(t, http.StatusUnauthorized, rec.Code)
		assert.Empty(t, rec.Result().Cookies())

		// Order 2: rotation finishes in flight, logout runs before client receives response; late cookie is dead.
		s2, err := NewUserSession([]byte("bob"), time.Now(), p.sessionPolicy)
		require.NoError(t, err)
		token2, err := store.Create(s2)
		require.NoError(t, err)
		time.Sleep(p.sessionPolicy.RotationInterval)

		rotRec := access(token2)
		require.Equal(t, http.StatusOK, rotRec.Code)
		lateCookie := findCookie(t, rotRec, p.cookieSettings.userSessionName)
		require.Equal(t, http.StatusNoContent, logout(token2).Code)
		assert.Equal(t, http.StatusUnauthorized, access(lateCookie.Value).Code)
		assert.Equal(t, http.StatusUnauthorized, access(token2).Code)

		// Expired previous ID must not revoke the current ID.
		s3, err := NewUserSession([]byte("carol"), time.Now(), p.sessionPolicy)
		require.NoError(t, err)
		token3, err := store.Create(s3)
		require.NoError(t, err)
		time.Sleep(p.sessionPolicy.RotationInterval)
		rotRec = access(token3)
		require.Equal(t, http.StatusOK, rotRec.Code)
		current3 := findCookie(t, rotRec, p.cookieSettings.userSessionName).Value
		time.Sleep(p.sessionPolicy.GracePeriod)
		require.Equal(t, http.StatusNoContent, logout(token3).Code)
		assert.Equal(t, http.StatusOK, access(current3).Code)
	})
}

func TestAuthAndLogoutFailClosedOnErrorsAndMalformedCookies(t *testing.T) {
	t.Run("access backend error bypasses redirect and callbacks without leaking logs", func(t *testing.T) {
		logs := &captureLogger{}
		p := securityPasskey(t, WithLogger(logs))
		store := p.userSessionStore.(*MockUserSessionStore)
		store.On("Access", "secret-token", SessionAccessActive, p.sessionPolicy).Return(SessionAccessResult{}, false, errors.New("secret db password")).Once()
		called := false
		handler := p.Auth("user", func(http.ResponseWriter, *http.Request) { called = true }, func(http.ResponseWriter, *http.Request) { called = true })(
			http.HandlerFunc(func(http.ResponseWriter, *http.Request) { called = true }),
		)
		req := httptest.NewRequest(http.MethodGet, "/private", http.NoBody)
		req.AddCookie(&http.Cookie{Name: p.cookieSettings.userSessionName, Value: "secret-token"})
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		assert.Equal(t, http.StatusInternalServerError, rec.Code)
		assert.JSONEq(t, `"internal server error"`, rec.Body.String())
		assert.NotContains(t, rec.Body.String(), "secret db password")
		for _, entry := range logs.logs {
			assert.NotContains(t, entry, "secret db password")
			assert.NotContains(t, entry, "secret-token")
		}
		assert.False(t, called)
		assert.Empty(t, rec.Result().Cookies())
	})

	t.Run("empty and malformed cookies rejected before store lookup", func(t *testing.T) {
		for _, bad := range []string{"", "bad value", "bad;value", "bad,value", `bad"value`, `bad\value`, "bad\x01value"} {
			assert.False(t, isValidSessionToken("__Host-pkUsid", bad), "%q", bad)
		}
		for _, value := range []string{"", "bad value", "bad,value", `bad\value`, "bad\x01value"} {
			p := securityPasskey(t)
			called := false
			handler := p.Auth("user", func(http.ResponseWriter, *http.Request) { called = true }, nil)(
				http.HandlerFunc(func(http.ResponseWriter, *http.Request) { called = true }),
			)
			req := httptest.NewRequest(http.MethodGet, "/private", http.NoBody)
			req.Header.Set("Cookie", fmt.Sprintf("%s=%s", p.cookieSettings.userSessionName, value))
			rec := httptest.NewRecorder()
			handler.ServeHTTP(rec, req)
			assert.Equal(t, http.StatusUnauthorized, rec.Code)
			assert.False(t, called)
			assert.Empty(t, rec.Result().Cookies())
		}
	})

	t.Run("logout backend error returns 500 and retains cookie without leaking logs", func(t *testing.T) {
		logs := &captureLogger{}
		p := securityPasskey(t, WithLogger(logs))
		store := p.userSessionStore.(*MockUserSessionStore)
		store.On("Revoke", "secret-token").Return(errors.New("secret revoke error")).Once()
		req := withAllowedOrigin(httptest.NewRequest(http.MethodPost, "/logout", http.NoBody))
		req.AddCookie(&http.Cookie{Name: p.cookieSettings.userSessionName, Value: "secret-token"})
		rec := httptest.NewRecorder()
		p.Logout(rec, req)
		assert.Equal(t, http.StatusInternalServerError, rec.Code)
		assert.JSONEq(t, `"internal server error"`, rec.Body.String())
		for _, entry := range logs.logs {
			assert.NotContains(t, entry, "secret revoke error")
			assert.NotContains(t, entry, "secret-token")
		}
		assert.Empty(t, rec.Result().Cookies())
	})

	t.Run("login rejects invalid token returned by store", func(t *testing.T) {
		for _, badToken := range []string{"", "bad;token"} {
			f := newLoginReplayFixture(t)
			f.users.On("Get", f.userID).Return(f.user, nil).Once()
			f.users.On("UpdateCredential", f.userID, mock.AnythingOfType("webauthn.Credential")).Return(nil).Once()
			f.authSessions.genToken = func() (string, error) { return badToken, nil }
			rec := f.finish(f.assertion)
			assert.Equal(t, http.StatusInternalServerError, rec.Code)
			assert.JSONEq(t, `"internal server error"`, rec.Body.String())
			assertLoginCookieCleared(t, f.p, rec)
			for _, c := range rec.Result().Cookies() {
				assert.NotEqual(t, f.p.cookieSettings.userSessionName, c.Name)
			}
		}
	})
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
