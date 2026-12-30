package passkey

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/fxamacker/cbor/v2"
	"github.com/go-webauthn/webauthn/protocol"
	"github.com/go-webauthn/webauthn/webauthn"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"
)

func TestWithUserSessionRenewalValidation(t *testing.T) {
	baseCfg := func(store SessionStore[UserSessionData]) Config {
		return Config{
			WebauthnConfig: &webauthn.Config{
				RPDisplayName: "Passkey Test",
				RPID:          "example.com",
				RPOrigins:     []string{"https://example.com"},
			},
			UserStore:                NewMockUserStore(t),
			LoginSessionStore:        NewMockSessionStore[webauthn.SessionData](t),
			RegistrationSessionStore: NewMockSessionStore[RegistrationSessionData](t),
			UserSessionStore:         store,
		}
	}

	t.Run("disabled mode accepts legacy store and keeps default max age", func(t *testing.T) {
		for _, maxAge := range []time.Duration{0, -time.Second, 30 * time.Minute} {
			p, err := New(baseCfg(NewMockSessionStore[UserSessionData](t)), WithUserSessionMaxAge(maxAge))
			require.NoError(t, err)
			assert.False(t, p.renewal.enabled)
		}
	})

	t.Run("rejects incompatible legacy store", func(t *testing.T) {
		_, err := New(baseCfg(NewMockSessionStore[UserSessionData](t)), WithUserSessionRenewal(30*time.Minute, 4*time.Hour))
		require.Error(t, err)
	})

	t.Run("rejects typed-nil renewable store", func(t *testing.T) {
		var nilStore *testRenewableStore
		_, err := New(baseCfg(nilStore), WithUserSessionRenewal(30*time.Minute, 4*time.Hour))
		require.Error(t, err)
	})

	tests := []struct {
		name    string
		opts    []Option
		wantErr bool
	}{
		{
			name: "valid renewal before max age",
			opts: []Option{WithUserSessionRenewal(30*time.Minute, 4*time.Hour), WithUserSessionMaxAge(60 * time.Minute)},
		},
		{
			name: "valid renewal after max age",
			opts: []Option{WithUserSessionMaxAge(60 * time.Minute), WithUserSessionRenewal(30*time.Minute, 4*time.Hour)},
		},
		{
			name: "valid minimum renewable max age",
			opts: []Option{WithUserSessionMaxAge(2 * time.Second), WithUserSessionRenewal(time.Second, 4*time.Second)},
		},
		{
			name: "valid fractional max age with 1s window",
			opts: []Option{WithUserSessionMaxAge(2750 * time.Millisecond), WithUserSessionRenewal(time.Second, 5*time.Second)},
		},
		{
			name:    "sub-second window rejected for 2s max age",
			opts:    []Option{WithUserSessionMaxAge(2 * time.Second), WithUserSessionRenewal(500*time.Millisecond, 4*time.Second)},
			wantErr: true,
		},
		{
			name:    "sub-second window rejected for fractional 2.75s max age",
			opts:    []Option{WithUserSessionMaxAge(2750 * time.Millisecond), WithUserSessionRenewal(500*time.Millisecond, 5*time.Second)},
			wantErr: true,
		},
		{
			name:    "one-second max age rejected",
			opts:    []Option{WithUserSessionMaxAge(time.Second), WithUserSessionRenewal(time.Second, 2*time.Second)},
			wantErr: true,
		},
		{
			name:    "fractional max age below two seconds rejected",
			opts:    []Option{WithUserSessionMaxAge(1500 * time.Millisecond), WithUserSessionRenewal(time.Second, 3*time.Second)},
			wantErr: true,
		},
		{
			name:    "window >= max age (max age after)",
			opts:    []Option{WithUserSessionRenewal(30*time.Minute, 4*time.Hour), WithUserSessionMaxAge(20 * time.Minute)},
			wantErr: true,
		},
		{
			name:    "window >= max age (max age before)",
			opts:    []Option{WithUserSessionMaxAge(20 * time.Minute), WithUserSessionRenewal(30*time.Minute, 4*time.Hour)},
			wantErr: true,
		},
		{
			name:    "window == max age",
			opts:    []Option{WithUserSessionMaxAge(60 * time.Minute), WithUserSessionRenewal(60*time.Minute, 4*time.Hour)},
			wantErr: true,
		},
		{
			name:    "zero window",
			opts:    []Option{WithUserSessionRenewal(0, 4*time.Hour)},
			wantErr: true,
		},
		{
			name:    "negative window",
			opts:    []Option{WithUserSessionRenewal(-time.Minute, 4*time.Hour)},
			wantErr: true,
		},
		{
			name:    "zero absolute lifetime",
			opts:    []Option{WithUserSessionRenewal(30*time.Minute, 0)},
			wantErr: true,
		},
		{
			name:    "negative absolute lifetime",
			opts:    []Option{WithUserSessionRenewal(30*time.Minute, -time.Hour)},
			wantErr: true,
		},
		{
			name:    "absolute lifetime == max age",
			opts:    []Option{WithUserSessionMaxAge(60 * time.Minute), WithUserSessionRenewal(30*time.Minute, 60*time.Minute)},
			wantErr: true,
		},
		{
			name:    "absolute lifetime < max age",
			opts:    []Option{WithUserSessionMaxAge(60 * time.Minute), WithUserSessionRenewal(30*time.Minute, 45*time.Minute)},
			wantErr: true,
		},
		{
			name:    "max age zero before renewal",
			opts:    []Option{WithUserSessionMaxAge(0), WithUserSessionRenewal(30*time.Minute, 4*time.Hour)},
			wantErr: true,
		},
		{
			name:    "max age zero after renewal",
			opts:    []Option{WithUserSessionRenewal(30*time.Minute, 4*time.Hour), WithUserSessionMaxAge(0)},
			wantErr: true,
		},
		{
			name:    "max age negative with renewal",
			opts:    []Option{WithUserSessionRenewal(30*time.Minute, 4*time.Hour), WithUserSessionMaxAge(-time.Minute)},
			wantErr: true,
		},
		{
			name:    "max age truncates cookie lifetime to zero",
			opts:    []Option{WithUserSessionMaxAge(999 * time.Millisecond), WithUserSessionRenewal(500*time.Millisecond, 2*time.Second)},
			wantErr: true,
		},
		{
			name:    "max age exceeds portable int32 seconds",
			opts:    []Option{WithUserSessionMaxAge(maxSessionDuration + time.Second), WithUserSessionRenewal(time.Hour, maxSessionDuration+2*time.Second)},
			wantErr: true,
		},
		{
			name:    "absolute lifetime exceeds portable int32 seconds",
			opts:    []Option{WithUserSessionMaxAge(time.Hour), WithUserSessionRenewal(30*time.Minute, maxSessionDuration+time.Second)},
			wantErr: true,
		},
		{
			name:    "infinite-like MaxInt64 absolute lifetime rejected",
			opts:    []Option{WithUserSessionMaxAge(time.Hour), WithUserSessionRenewal(30*time.Minute, time.Duration(math.MaxInt64))},
			wantErr: true,
		},
		{
			name: "last max age wins (invalid then valid)",
			opts: []Option{WithUserSessionMaxAge(0), WithUserSessionMaxAge(60 * time.Minute), WithUserSessionRenewal(30*time.Minute, 4*time.Hour)},
		},
		{
			name:    "last max age wins (valid then invalid)",
			opts:    []Option{WithUserSessionMaxAge(60 * time.Minute), WithUserSessionMaxAge(0), WithUserSessionRenewal(30*time.Minute, 4*time.Hour)},
			wantErr: true,
		},
		{
			name: "last renewal option wins (invalid then valid)",
			opts: []Option{WithUserSessionRenewal(0, 0), WithUserSessionRenewal(30*time.Minute, 4*time.Hour)},
		},
		{
			name:    "last renewal option wins (valid then invalid)",
			opts:    []Option{WithUserSessionRenewal(30*time.Minute, 4*time.Hour), WithUserSessionRenewal(0, 0)},
			wantErr: true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			store := newTestRenewableStore()
			p, err := New(baseCfg(store), tt.opts...)
			if tt.wantErr {
				require.Error(t, err)
				return
			}
			require.NoError(t, err)
			assert.True(t, p.renewal.enabled)
		})
	}
}

func TestRenewSessionDisabled(t *testing.T) {
	p := securityPasskey(t)
	rec := newTrackingRecorder()
	req := httptest.NewRequest(http.MethodPost, "/action", http.NoBody)

	renewed, err := p.RenewSession(rec, req)
	assert.False(t, renewed)
	require.ErrorIs(t, err, ErrSessionRenewalDisabled)
	assertNoResponseSideEffects(t, rec)
}

func TestRenewSessionFullLifecycleAndBounds(t *testing.T) {
	t.Run("window boundaries, passive auth, control expiry, clamping, and hard limit", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			start := time.Now().UTC()
			f := newRenewableFixture(t, WithUserSessionMaxAge(60*time.Minute), WithUserSessionRenewal(30*time.Minute, 4*time.Hour))

			// Log in primary session, control session (never renewed), and a second device for the same user.
			primaryCookie := f.login(t)
			controlCookie := f.login(t)
			secondCookie := f.login(t)

			rec, ok := f.sessions.GetRenewable(primaryCookie.Value)
			require.True(t, ok)
			assert.Equal(t, start.Add(60*time.Minute), rec.Session.Expires)
			assert.Equal(t, start.Add(4*time.Hour), rec.AbsoluteExpires)
			assert.Equal(t, 3600, primaryCookie.MaxAge)

			// T+20m -> 40m remaining (> 30m window): no-op, no cookie.
			advanceTo(start, 20*time.Minute)
			renewed, res, err := f.authAndRenew(primaryCookie)
			assert.False(t, renewed)
			require.NoError(t, err)
			assertNoResponseSideEffects(t, res)

			// T+29m59s -> 30m01s remaining (> 30m window): no-op.
			advanceTo(start, 30*time.Minute-time.Second)
			renewed, res, err = f.authAndRenew(primaryCookie)
			assert.False(t, renewed)
			require.NoError(t, err)
			assertNoResponseSideEffects(t, res)

			// T+30m -> exact window boundary (30m remaining): extends to T+90m.
			advanceTo(start, 30*time.Minute)
			renewed, res, err = f.authAndRenew(primaryCookie)
			require.NoError(t, err)
			assert.True(t, renewed)
			updated := requireSingleCookie(t, res, f.p.cookieSettings.userSessionName)
			assert.Equal(t, primaryCookie.Value, updated.Value)
			assert.Equal(t, 3600, updated.MaxAge)
			rec, ok = f.sessions.GetRenewable(primaryCookie.Value)
			require.True(t, ok)
			assert.Equal(t, start.Add(90*time.Minute), rec.Session.Expires)
			assert.Equal(t, start.Add(4*time.Hour), rec.AbsoluteExpires)

			// Calling Auth alone at T+55m never extends the deadline.
			advanceTo(start, 55*time.Minute)
			authRes := f.callAuth(primaryCookie)
			assert.Equal(t, http.StatusNoContent, authRes.Code)
			assert.Empty(t, authRes.Result().Cookies())
			rec, ok = f.sessions.GetRenewable(primaryCookie.Value)
			require.True(t, ok)
			assert.Equal(t, start.Add(90*time.Minute), rec.Session.Expires)

			// Advance second session to T+115m via T+55m renewal (matches issue example: 09:55 -> 10:55).
			renewed, res, err = f.authAndRenew(secondCookie)
			require.NoError(t, err)
			assert.True(t, renewed)
			assert.Equal(t, 3600, requireSingleCookie(t, res, f.p.cookieSettings.userSessionName).MaxAge)
			rec2, ok := f.sessions.GetRenewable(secondCookie.Value)
			require.True(t, ok)
			assert.Equal(t, start.Add(115*time.Minute), rec2.Session.Expires)

			// At T+60m (initial expiry): control session fails, primary and second still succeed.
			advanceTo(start, 60*time.Minute)
			assert.Equal(t, http.StatusUnauthorized, f.callAuth(controlCookie).Code)
			assert.Equal(t, http.StatusNoContent, f.callAuth(primaryCookie).Code)
			assert.Equal(t, http.StatusNoContent, f.callAuth(secondCookie).Code)

			// Repeated qualifying renewals clamp at T+4h (hard cap).
			// Primary currently expires at T+90m.
			advanceTo(start, 80*time.Minute) // -> T+140m
			renewed, res, err = f.authAndRenew(primaryCookie)
			require.NoError(t, err)
			assert.True(t, renewed)
			assert.Equal(t, 3600, requireSingleCookie(t, res, f.p.cookieSettings.userSessionName).MaxAge)

			advanceTo(start, 130*time.Minute) // -> T+190m
			renewed, res, err = f.authAndRenew(primaryCookie)
			require.NoError(t, err)
			assert.True(t, renewed)
			assert.Equal(t, 3600, requireSingleCookie(t, res, f.p.cookieSettings.userSessionName).MaxAge)

			advanceTo(start, 189*time.Minute) // 1m before T+190m -> min(T+249m, T+240m) = T+240m
			renewed, res, err = f.authAndRenew(primaryCookie)
			require.NoError(t, err)
			assert.True(t, renewed)
			assert.Equal(t, 51*60, requireSingleCookie(t, res, f.p.cookieSettings.userSessionName).MaxAge)
			rec, ok = f.sessions.GetRenewable(primaryCookie.Value)
			require.True(t, ok)
			assert.Equal(t, start.Add(4*time.Hour), rec.Session.Expires)
			assert.Equal(t, start.Add(4*time.Hour), rec.AbsoluteExpires)

			// At T+225m: already at absolute limit, so zero gain -> no-op, no cookie.
			advanceTo(start, 225*time.Minute)
			renewed, res, err = f.authAndRenew(primaryCookie)
			assert.False(t, renewed)
			require.NoError(t, err)
			assertNoResponseSideEffects(t, res)

			// One second before hard deadline: Auth still succeeds.
			advanceTo(start, 4*time.Hour-time.Second)
			assert.Equal(t, http.StatusNoContent, f.callAuth(primaryCookie).Code)

			// Exact hard deadline equality: Auth rejects.
			advanceTo(start, 4*time.Hour)
			assert.Equal(t, http.StatusUnauthorized, f.callAuth(primaryCookie).Code)
		})
	})

	t.Run("logout revokes copied cookie without affecting second device", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			start := time.Now().UTC()
			f := newRenewableFixture(t, WithUserSessionMaxAge(60*time.Minute), WithUserSessionRenewal(30*time.Minute, 4*time.Hour))

			thirdCookie := f.login(t)
			fourthCookie := f.login(t)
			copiedThird := *thirdCookie

			advanceTo(start, 40*time.Minute)
			renewed, res, err := f.authAndRenew(thirdCookie)
			require.NoError(t, err)
			assert.True(t, renewed)
			requireSingleCookie(t, res, f.p.cookieSettings.userSessionName)

			logoutReq := withAllowedOrigin(httptest.NewRequest(http.MethodPost, "/logout", http.NoBody))
			logoutReq.AddCookie(thirdCookie)
			logoutRes := httptest.NewRecorder()
			f.p.Logout(logoutRes, logoutReq)
			assert.Equal(t, http.StatusNoContent, logoutRes.Code)

			assert.Equal(t, http.StatusUnauthorized, f.callAuth(&copiedThird).Code)
			assert.Equal(t, http.StatusNoContent, f.callAuth(fourthCookie).Code)
		})
	})
}

func TestRenewSessionSubSecondAndPostCommitClock(t *testing.T) {
	t.Run("skips extension when remaining whole seconds < 1", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			start := time.Now().UTC()
			f := newRenewableFixture(t, WithUserSessionMaxAge(10*time.Second), WithUserSessionRenewal(5*time.Second, 20*time.Second))
			cookie := f.login(t)

			// Craft remaining time 500ms before hard deadline with expires 400ms before hard deadline (still live).
			f.sessions.mu.Lock()
			rec := f.sessions.sessions[cookie.Value]
			rec.Session.Expires = start.Add(19*time.Second + 600*time.Millisecond)
			rec.AbsoluteExpires = start.Add(20 * time.Second)
			f.sessions.sessions[cookie.Value] = rec
			f.sessions.mu.Unlock()

			advanceTo(start, 19*time.Second+500*time.Millisecond)
			renewed, res, err := f.authAndRenew(cookie)
			assert.False(t, renewed)
			require.NoError(t, err)
			assertNoResponseSideEffects(t, res)

			got, ok := f.sessions.GetRenewable(cookie.Value)
			require.True(t, ok)
			assert.Equal(t, start.Add(19*time.Second+600*time.Millisecond), got.Session.Expires)
		})
	})

	t.Run("fractional 2.75s lifetime with 1s window renews before initial cookie expires", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			start := time.Now().UTC()
			f := newRenewableFixture(t, WithUserSessionMaxAge(2750*time.Millisecond), WithUserSessionRenewal(time.Second, 5*time.Second))
			cookie := f.login(t)
			assert.Equal(t, 2, cookie.MaxAge)

			advanceTo(start, 1750*time.Millisecond)
			renewed, res, err := f.authAndRenew(cookie)
			require.NoError(t, err)
			assert.True(t, renewed)
			assert.Equal(t, 2, requireSingleCookie(t, res, f.p.cookieSettings.userSessionName).MaxAge)
			got, ok := f.sessions.GetRenewable(cookie.Value)
			require.True(t, ok)
			assert.Equal(t, start.Add(4500*time.Millisecond), got.Session.Expires)
		})
	})

	t.Run("minimum 2s lifetime emits positive cookie after 1ns store delay", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			start := time.Now().UTC()
			f := newRenewableFixture(t, WithUserSessionMaxAge(2*time.Second), WithUserSessionRenewal(time.Second, 4*time.Second))
			cookie := f.login(t)
			advanceTo(start, time.Second)
			f.sessions.afterExtend = func() {
				time.Sleep(time.Nanosecond)
			}

			renewed, res, err := f.authAndRenew(cookie)
			require.NoError(t, err)
			assert.True(t, renewed)
			updated := requireSingleCookie(t, res, f.p.cookieSettings.userSessionName)
			assert.Equal(t, 1, updated.MaxAge)
			got, ok := f.sessions.GetRenewable(cookie.Value)
			require.True(t, ok)
			assert.Equal(t, start.Add(3*time.Second), got.Session.Expires)
		})
	})

	t.Run("adjusts cookie max age after store latency", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			start := time.Now().UTC()
			f := newRenewableFixture(t, WithUserSessionMaxAge(60*time.Second), WithUserSessionRenewal(30*time.Second, 4*time.Minute))
			cookie := f.login(t)
			advanceTo(start, 40*time.Second)
			f.sessions.afterExtend = func() {
				time.Sleep(2500 * time.Millisecond)
			}

			renewed, res, err := f.authAndRenew(cookie)
			require.NoError(t, err)
			assert.True(t, renewed)
			updated := requireSingleCookie(t, res, f.p.cookieSettings.userSessionName)
			assert.Equal(t, 57, updated.MaxAge)
		})
	})

	t.Run("suppresses cookie if clock crosses newExpires after commit", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			start := time.Now().UTC()
			f := newRenewableFixture(t, WithUserSessionMaxAge(60*time.Second), WithUserSessionRenewal(30*time.Second, 4*time.Minute))
			cookie := f.login(t)
			advanceTo(start, 40*time.Second)
			f.sessions.afterExtend = func() {
				time.Sleep(60 * time.Second)
			}

			renewed, res, err := f.authAndRenew(cookie)
			assert.False(t, renewed)
			require.ErrorIs(t, err, ErrInvalidSession)
			assertNoResponseSideEffects(t, res)
		})
	})

	t.Run("suppresses cookie if less than one second remains after commit", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			start := time.Now().UTC()
			f := newRenewableFixture(t, WithUserSessionMaxAge(60*time.Second), WithUserSessionRenewal(30*time.Second, 4*time.Minute))
			cookie := f.login(t)
			advanceTo(start, 40*time.Second)
			f.sessions.afterExtend = func() {
				time.Sleep(59*time.Second + 500*time.Millisecond)
			}

			renewed, res, err := f.authAndRenew(cookie)
			assert.False(t, renewed)
			require.NoError(t, err)
			assertNoResponseSideEffects(t, res)
		})
	})

	t.Run("second renewal on same request snapshot returns no-op", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			start := time.Now().UTC()
			f := newRenewableFixture(t, WithUserSessionMaxAge(60*time.Minute), WithUserSessionRenewal(30*time.Minute, 4*time.Hour))
			cookie := f.login(t)
			advanceTo(start, 45*time.Minute)

			var r1, r2 bool
			var e1, e2 error
			var w1, w2 *trackingRecorder
			handler := f.p.Auth(AuthUserIDKey("user"), nil, Unauthorized)(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
				w1 = newTrackingRecorder()
				r1, e1 = f.p.RenewSession(w1, r)
				w2 = newTrackingRecorder()
				r2, e2 = f.p.RenewSession(w2, r)
			}))
			req := httptest.NewRequest(http.MethodPost, "/write", http.NoBody)
			req.AddCookie(cookie)
			handler.ServeHTTP(httptest.NewRecorder(), req)

			require.NoError(t, e1)
			assert.True(t, r1)
			requireSingleCookie(t, w1, f.p.cookieSettings.userSessionName)
			require.NoError(t, e2)
			assert.False(t, r2)
			assertNoResponseSideEffects(t, w2)
		})
	})
}

func TestRenewSessionRejectsInvalidRequestsAndErrors(t *testing.T) {
	t.Run("nil passkey, writer, or request", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			var nilP *Passkey
			rec := httptest.NewRecorder()
			req := httptest.NewRequest(http.MethodPost, "/write", http.NoBody)
			ok, err := nilP.RenewSession(rec, req)
			assert.False(t, ok)
			require.ErrorIs(t, err, ErrSessionRenewalDisabled)

			f := newRenewableFixture(t, WithUserSessionRenewal(30*time.Minute, 4*time.Hour))
			ok, err = f.p.RenewSession(nil, req)
			assert.False(t, ok)
			require.ErrorIs(t, err, ErrInvalidSession)
			ok, err = f.p.RenewSession(rec, nil)
			assert.False(t, ok)
			require.ErrorIs(t, err, ErrInvalidSession)
		})
	})

	t.Run("unauthenticated, wrong instance, mutated identity, missing/duplicate/substituted cookie", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			start := time.Now().UTC()
			f1 := newRenewableFixture(t, WithUserSessionRenewal(30*time.Minute, 4*time.Hour))
			f2 := newRenewableFixture(t, WithUserSessionRenewal(30*time.Minute, 4*time.Hour))
			c1 := f1.login(t)
			c2 := f1.login(t)
			advanceTo(start, 45*time.Minute)

			// No Auth context.
			rec := newTrackingRecorder()
			req := httptest.NewRequest(http.MethodPost, "/write", http.NoBody)
			req.AddCookie(c1)
			ok, err := f1.p.RenewSession(rec, req)
			assert.False(t, ok)
			require.ErrorIs(t, err, ErrInvalidSession)
			assertNoResponseSideEffects(t, rec)

			runWithAuth := func(mutate func(*http.Request) *http.Request, target *Passkey) (bool, *trackingRecorder, error) {
				t.Helper()
				var renewed bool
				var renewErr error
				out := newTrackingRecorder()
				handler := f1.p.Auth(AuthUserIDKey("user"), nil, Unauthorized)(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
					r = mutate(r)
					renewed, renewErr = target.RenewSession(out, r)
				}))
				req := httptest.NewRequest(http.MethodPost, "/write", http.NoBody)
				req.AddCookie(c1)
				outer := httptest.NewRecorder()
				handler.ServeHTTP(outer, req)
				require.Equal(t, http.StatusOK, outer.Code)
				return renewed, out, renewErr
			}

			// Wrong Passkey instance.
			ok, out, err := runWithAuth(func(r *http.Request) *http.Request { return r }, f2.p)
			assert.False(t, ok)
			require.ErrorIs(t, err, ErrInvalidSession)
			assertNoResponseSideEffects(t, out)

			// Substituted valid cookie.
			ok, out, err = runWithAuth(func(r *http.Request) *http.Request {
				r = r.Clone(r.Context())
				r.Header.Set("Cookie", c2.Name+"="+c2.Value)
				return r
			}, f1.p)
			assert.False(t, ok)
			require.ErrorIs(t, err, ErrInvalidSession)
			assertNoResponseSideEffects(t, out)

			// Missing cookie.
			ok, out, err = runWithAuth(func(r *http.Request) *http.Request {
				r = r.Clone(r.Context())
				r.Header.Del("Cookie")
				return r
			}, f1.p)
			assert.False(t, ok)
			require.ErrorIs(t, err, ErrInvalidSession)
			assertNoResponseSideEffects(t, out)

			// Duplicate cookies (same header and separate headers).
			for _, hdr := range [][]string{{c1.Name + "=" + c1.Value + "; " + c1.Name + "=" + c2.Value}, {c1.Name + "=" + c1.Value, c1.Name + "=" + c2.Value}} {
				ok, out, err = runWithAuth(func(r *http.Request) *http.Request {
					r = r.Clone(r.Context())
					r.Header["Cookie"] = hdr
					return r
				}, f1.p)
				assert.False(t, ok)
				require.ErrorIs(t, err, ErrInvalidSession)
				assertNoResponseSideEffects(t, out)
			}

			// Replaced userID in context.
			ok, out, err = runWithAuth(func(r *http.Request) *http.Request {
				return r.WithContext(context.WithValue(r.Context(), AuthUserIDKey("user"), []byte("other-user")))
			}, f1.p)
			assert.False(t, ok)
			require.ErrorIs(t, err, ErrInvalidSession)
			assertNoResponseSideEffects(t, out)

			// Mutated slice from UserIDFromCtx must fail identity check without corrupting snapshot.
			ok, out, err = runWithAuth(func(r *http.Request) *http.Request {
				uid, valid := UserIDFromCtx(r.Context(), AuthUserIDKey("user"))
				require.True(t, valid)
				uid[0] ^= 0xff
				return r
			}, f1.p)
			assert.False(t, ok)
			require.ErrorIs(t, err, ErrInvalidSession)
			assertNoResponseSideEffects(t, out)

			// Unmutated request still succeeds.
			ok, out, err = runWithAuth(func(r *http.Request) *http.Request { return r }, f1.p)
			require.NoError(t, err)
			assert.True(t, ok)
			requireSingleCookie(t, out, f1.p.cookieSettings.userSessionName)
		})
	})

	t.Run("legacy, malformed, wrong purpose, and expired records rejected by Auth", func(t *testing.T) {
		cases := []struct {
			name   string
			token  string
			record func(start time.Time) RenewableUserSessionData
		}{
			{"legacy missing absolute", "legacy", func(start time.Time) RenewableUserSessionData {
				return RenewableUserSessionData{Session: UserSessionData{Purpose: userSessionPurpose, UserID: []byte("u"), Expires: start.Add(time.Hour)}}
			}},
			{"wrong purpose", "purpose", func(start time.Time) RenewableUserSessionData {
				return RenewableUserSessionData{Session: UserSessionData{Purpose: "passkey:login:v1", UserID: []byte("u"), Expires: start.Add(time.Hour)}, AbsoluteExpires: start.Add(2 * time.Hour)}
			}},
			{"empty user id", "empty-uid", func(start time.Time) RenewableUserSessionData {
				return RenewableUserSessionData{Session: UserSessionData{Purpose: userSessionPurpose, Expires: start.Add(time.Hour)}, AbsoluteExpires: start.Add(2 * time.Hour)}
			}},
			{"zero expires", "zero-exp", func(start time.Time) RenewableUserSessionData {
				return RenewableUserSessionData{Session: UserSessionData{Purpose: userSessionPurpose, UserID: []byte("u")}, AbsoluteExpires: start.Add(2 * time.Hour)}
			}},
			{"expires after absolute", "inv-order", func(start time.Time) RenewableUserSessionData {
				return RenewableUserSessionData{Session: UserSessionData{Purpose: userSessionPurpose, UserID: []byte("u"), Expires: start.Add(3 * time.Hour)}, AbsoluteExpires: start.Add(2 * time.Hour)}
			}},
			{"exact idle expiry", "eq-exp", func(start time.Time) RenewableUserSessionData {
				return RenewableUserSessionData{Session: UserSessionData{Purpose: userSessionPurpose, UserID: []byte("u"), Expires: start}, AbsoluteExpires: start.Add(2 * time.Hour)}
			}},
			{"exact absolute expiry", "eq-abs", func(start time.Time) RenewableUserSessionData {
				return RenewableUserSessionData{Session: UserSessionData{Purpose: userSessionPurpose, UserID: []byte("u"), Expires: start.Add(time.Hour)}, AbsoluteExpires: start}
			}},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				synctest.Test(t, func(t *testing.T) {
					start := time.Now().UTC()
					f := newRenewableFixture(t, WithUserSessionRenewal(30*time.Minute, 4*time.Hour))
					f.sessions.mu.Lock()
					f.sessions.sessions[tc.token] = tc.record(start)
					f.sessions.mu.Unlock()
					res := f.callAuth(&http.Cookie{Name: f.p.cookieSettings.userSessionName, Value: tc.token})
					assert.Equal(t, http.StatusUnauthorized, res.Code)
					assert.Empty(t, res.Result().Cookies())
				})
			})
		}
	})

	t.Run("stale rollback, mismatched immutable fields, backend error, unknown result", func(t *testing.T) {
		for _, tc := range []struct {
			name    string
			mutate  func(f *renewableFixture, token string)
			wantErr error
		}{
			{
				name: "rolled back expires",
				mutate: func(f *renewableFixture, token string) {
					f.sessions.mu.Lock()
					rec := f.sessions.sessions[token]
					rec.Session.Expires = rec.Session.Expires.Add(-time.Minute)
					f.sessions.sessions[token] = rec
					f.sessions.mu.Unlock()
				},
				wantErr: ErrInvalidSession,
			},
			{
				name: "changed user id",
				mutate: func(f *renewableFixture, token string) {
					f.sessions.mu.Lock()
					rec := f.sessions.sessions[token]
					rec.Session.UserID = []byte("attacker")
					f.sessions.sessions[token] = rec
					f.sessions.mu.Unlock()
				},
				wantErr: ErrInvalidSession,
			},
			{
				name: "changed absolute deadline",
				mutate: func(f *renewableFixture, token string) {
					f.sessions.mu.Lock()
					rec := f.sessions.sessions[token]
					rec.AbsoluteExpires = rec.AbsoluteExpires.Add(time.Hour)
					f.sessions.sessions[token] = rec
					f.sessions.mu.Unlock()
				},
				wantErr: ErrInvalidSession,
			},
			{
				name: "changed purpose",
				mutate: func(f *renewableFixture, token string) {
					f.sessions.mu.Lock()
					rec := f.sessions.sessions[token]
					rec.Session.Purpose = "other"
					f.sessions.sessions[token] = rec
					f.sessions.mu.Unlock()
				},
				wantErr: ErrInvalidSession,
			},
			{
				name: "backend error sanitized",
				mutate: func(f *renewableFixture, _ string) {
					f.sessions.extendErr = errors.New("secret-db-password-and-token")
				},
				wantErr: ErrSessionRenewalFailed,
			},
			{
				name: "unknown result fails closed",
				mutate: func(f *renewableFixture, _ string) {
					f.sessions.forceResult = SessionRenewalResult(99)
					f.sessions.hasForcedResult = true
				},
				wantErr: ErrSessionRenewalFailed,
			},
		} {
			t.Run(tc.name, func(t *testing.T) {
				synctest.Test(t, func(t *testing.T) {
					start := time.Now().UTC()
					f := newRenewableFixture(t, WithUserSessionRenewal(30*time.Minute, 4*time.Hour))
					cookie := f.login(t)
					advanceTo(start, 45*time.Minute)
					f.sessions.beforeExtend = func() {
						tc.mutate(f, cookie.Value)
					}
					renewed, res, err := f.authAndRenew(cookie)
					assert.False(t, renewed)
					require.ErrorIs(t, err, tc.wantErr)
					assert.NotContains(t, err.Error(), "secret-db-password-and-token")
					assertNoResponseSideEffects(t, res)
				})
			})
		}
	})

	t.Run("finishLogin sanitizes renewable create errors", func(t *testing.T) {
		for _, tc := range []struct {
			name       string
			createErr  error
			wantStatus int
			wantBody   string
		}{
			{"generic error", errors.New("super-secret-dsn"), http.StatusInternalServerError, `"internal server error"`},
			{"store full wrapped", fmt.Errorf("secret-pool-info: %w", ErrSessionStoreFull), http.StatusServiceUnavailable, `"session storage is full"`},
		} {
			t.Run(tc.name, func(t *testing.T) {
				synctest.Test(t, func(t *testing.T) {
					f := newRenewableFixture(t, WithUserSessionRenewal(30*time.Minute, 4*time.Hour))
					log := &recordingLogger{}
					f.p.log = log
					f.sessions.createErr = tc.createErr

					rec := f.finishLoginRaw(t)
					assert.Equal(t, tc.wantStatus, rec.Code)
					assert.JSONEq(t, tc.wantBody, rec.Body.String())
					assert.NotContains(t, rec.Body.String(), "secret")
					assert.NotEmpty(t, log.errors)
					for _, msg := range log.errors {
						assert.NotContains(t, msg, "secret")
					}
				})
			})
		}
	})
}

func TestRenewSessionCookieAttributesAndPreservation(t *testing.T) {
	for _, tc := range []struct {
		name   string
		opts   []Option
		cookie string
		secure bool
	}{
		{"default secure", nil, "__Host-pkUsid", true},
		{"custom prefix", []Option{WithSessionCookieNamePrefix("Vault")}, "__Host-vaultUsid", true},
		{"insecure dev", []Option{WithInsecureCookie(), WithSessionCookieNamePrefix("Demo")}, "demoUsid", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				start := time.Now().UTC()
				opts := append([]Option{WithUserSessionMaxAge(60 * time.Minute), WithUserSessionRenewal(30*time.Minute, 4*time.Hour)}, tc.opts...)
				f := newRenewableFixture(t, opts...)
				c := f.login(t)
				require.Equal(t, tc.cookie, c.Name)

				advanceTo(start, 45*time.Minute)
				out := httptest.NewRecorder()
				http.SetCookie(out, &http.Cookie{Name: "app_csrf", Value: "keep-me", Path: "/", HttpOnly: true})
				var renewed bool
				var renewErr error
				handler := f.p.Auth(AuthUserIDKey("user"), nil, Unauthorized)(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					renewed, renewErr = f.p.RenewSession(w, r)
				}))
				req := httptest.NewRequest(http.MethodPost, "/write", http.NoBody)
				req.AddCookie(c)
				handler.ServeHTTP(out, req)

				require.NoError(t, renewErr)
				assert.True(t, renewed)
				cookies := out.Result().Cookies()
				require.Len(t, cookies, 2)
				assert.Equal(t, "app_csrf", cookies[0].Name)
				assert.Equal(t, "keep-me", cookies[0].Value)
				renewedCookie := cookies[1]
				assert.Equal(t, tc.cookie, renewedCookie.Name)
				assert.Equal(t, c.Value, renewedCookie.Value)
				assert.Equal(t, "/", renewedCookie.Path)
				assert.Empty(t, renewedCookie.Domain)
				assert.Equal(t, 3600, renewedCookie.MaxAge)
				assert.Equal(t, tc.secure, renewedCookie.Secure)
				assert.True(t, renewedCookie.HttpOnly)
				assert.Equal(t, http.SameSiteLaxMode, renewedCookie.SameSite)
				assert.Empty(t, out.Body.Bytes())
			})
		})
	}
}

func TestRenewSessionConcurrencyAndBarriers(t *testing.T) {
	t.Run("concurrent renewals emit exactly one cookie", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			start := time.Now().UTC()
			f := newRenewableFixture(t, WithUserSessionMaxAge(60*time.Minute), WithUserSessionRenewal(30*time.Minute, 4*time.Hour))
			cookie := f.login(t)
			advanceTo(start, 45*time.Minute)

			const workers = 8
			ready := make(chan struct{})
			release := make(chan struct{})
			var mu sync.Mutex
			entered := 0
			f.sessions.beforeExtend = func() {
				mu.Lock()
				entered++
				if entered == workers {
					close(ready)
				}
				mu.Unlock()
				<-release
			}

			type outcome struct {
				renewed bool
				err     error
				cookies int
			}
			results := make(chan outcome, workers)
			var wg sync.WaitGroup
			for range workers {
				wg.Go(func() {
					ok, res, err := f.authAndRenew(cookie)
					results <- outcome{renewed: ok, err: err, cookies: len(res.Result().Cookies())}
				})
			}
			<-ready
			close(release)
			wg.Wait()
			close(results)

			extended, noop := 0, 0
			for res := range results {
				require.NoError(t, res.err)
				if res.renewed {
					extended++
					assert.Equal(t, 1, res.cookies)
				} else {
					noop++
					assert.Zero(t, res.cookies)
				}
			}
			assert.Equal(t, 1, extended)
			assert.Equal(t, workers-1, noop)

			rec, ok := f.sessions.GetRenewable(cookie.Value)
			require.True(t, ok)
			assert.Equal(t, start.Add(105*time.Minute), rec.Session.Expires)
		})
	})

	t.Run("logout before renewal leaves session unusable", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			start := time.Now().UTC()
			f := newRenewableFixture(t, WithUserSessionMaxAge(60*time.Minute), WithUserSessionRenewal(30*time.Minute, 4*time.Hour))
			cookie := f.login(t)
			advanceTo(start, 45*time.Minute)

			inExtend := make(chan struct{})
			release := make(chan struct{})
			f.sessions.beforeExtend = func() {
				close(inExtend)
				<-release
			}

			done := startAsyncRenewal(f, cookie)
			<-inExtend
			f.sessions.Delete(cookie.Value)
			close(release)

			out := <-done
			assert.False(t, out.ok)
			require.ErrorIs(t, out.err, ErrInvalidSession)
			assertNoResponseSideEffects(t, out.res)
			assert.Equal(t, http.StatusUnauthorized, f.callAuth(cookie).Code)
		})
	})

	t.Run("renewal before logout never resurrects session", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			start := time.Now().UTC()
			f := newRenewableFixture(t, WithUserSessionMaxAge(60*time.Minute), WithUserSessionRenewal(30*time.Minute, 4*time.Hour))
			cookie := f.login(t)
			advanceTo(start, 45*time.Minute)

			committed := make(chan struct{})
			release := make(chan struct{})
			f.sessions.afterExtend = func() {
				close(committed)
				<-release
			}

			done := startAsyncRenewal(f, cookie)
			<-committed
			deleteDone := make(chan struct{})
			go func() {
				f.sessions.Delete(cookie.Value)
				close(deleteDone)
			}()
			close(release)

			out := <-done
			<-deleteDone
			require.NoError(t, out.err)
			assert.True(t, out.ok)
			updated := requireSingleCookie(t, out.res.ResponseRecorder, f.p.cookieSettings.userSessionName)
			assert.Equal(t, http.StatusUnauthorized, f.callAuth(updated).Code)
			_, ok := f.sessions.GetRenewable(updated.Value)
			assert.False(t, ok)
		})
	})

	t.Run("operation crossing expiry fails closed inside store lock", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			start := time.Now().UTC()
			f := newRenewableFixture(t, WithUserSessionMaxAge(60*time.Minute), WithUserSessionRenewal(30*time.Minute, 4*time.Hour))
			cookie := f.login(t)
			advanceTo(start, 60*time.Minute-time.Second)

			inExtend := make(chan struct{})
			release := make(chan struct{})
			f.sessions.beforeExtend = func() {
				close(inExtend)
				<-release
			}

			done := startAsyncRenewal(f, cookie)
			<-inExtend
			// Worker is durably blocked on <-release, so virtual time advances to exact expiry.
			advanceTo(start, 60*time.Minute)
			close(release)

			out := <-done
			assert.False(t, out.ok)
			require.ErrorIs(t, out.err, ErrInvalidSession)
			assertNoResponseSideEffects(t, out.res)
			_, ok := f.sessions.GetRenewable(cookie.Value)
			assert.False(t, ok)
		})
	})
}

type asyncRenewalResult struct {
	ok  bool
	res *trackingRecorder
	err error
}

func startAsyncRenewal(f *renewableFixture, cookie *http.Cookie) <-chan asyncRenewalResult {
	done := make(chan asyncRenewalResult, 1)
	go func() {
		ok, res, err := f.authAndRenew(cookie)
		done <- asyncRenewalResult{ok: ok, res: res, err: err}
	}()
	return done
}

func TestAuthSamplesClockAfterStoreLookup(t *testing.T) {
	for _, renewable := range []bool{false, true} {
		t.Run(fmt.Sprintf("renewable=%t", renewable), func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				start := time.Now().UTC()
				var opts []Option
				if renewable {
					opts = append(opts, WithUserSessionMaxAge(60*time.Minute), WithUserSessionRenewal(30*time.Minute, 4*time.Hour))
				}
				f := newRenewableFixture(t, opts...)
				cookie := f.login(t)
				advanceTo(start, 60*time.Minute-time.Millisecond)
				f.sessions.onGet = func() {
					// Simulate a slow store lookup crossing exact expiry before Auth validates the returned record.
					time.Sleep(time.Millisecond)
				}
				assert.Equal(t, http.StatusUnauthorized, f.callAuth(cookie).Code)
			})
		})
	}
}

func advanceTo(start time.Time, offset time.Duration) {
	time.Sleep(time.Until(start.Add(offset)))
}

type testRenewableStore struct {
	mu              sync.Mutex
	sessions        map[string]RenewableUserSessionData
	nextID          int
	createErr       error
	extendErr       error
	hasForcedResult bool
	forceResult     SessionRenewalResult
	beforeExtend    func()
	afterExtend     func()
	onGet           func()
}

func newTestRenewableStore() *testRenewableStore {
	return &testRenewableStore{
		sessions: make(map[string]RenewableUserSessionData),
	}
}

func (s *testRenewableStore) Create(data UserSessionData) (string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.createErr != nil {
		return "", s.createErr
	}
	s.nextID++
	token := fmt.Sprintf("renewable-session-%d", s.nextID)
	s.sessions[token] = RenewableUserSessionData{
		Session: UserSessionData{Purpose: data.Purpose, UserID: bytes.Clone(data.UserID), Expires: data.Expires.UTC()},
	}
	return token, nil
}

func (s *testRenewableStore) CreateRenewable(data RenewableUserSessionData) (string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.createErr != nil {
		return "", s.createErr
	}
	s.nextID++
	token := fmt.Sprintf("renewable-session-%d", s.nextID)
	s.sessions[token] = cloneRenewableUserSession(data)
	return token, nil
}

func (s *testRenewableStore) Get(token string) (*UserSessionData, bool) {
	s.mu.Lock()
	onGet := s.onGet
	rec, ok := s.sessions[token]
	now := time.Now()
	if !ok {
		s.mu.Unlock()
		return nil, false
	}
	if !now.Before(rec.Session.Expires) || (!rec.AbsoluteExpires.IsZero() && !now.Before(rec.AbsoluteExpires)) {
		delete(s.sessions, token)
		s.mu.Unlock()
		return nil, false
	}
	out := UserSessionData{Purpose: rec.Session.Purpose, UserID: bytes.Clone(rec.Session.UserID), Expires: rec.Session.Expires}
	s.mu.Unlock()
	if onGet != nil {
		onGet()
	}
	return &out, true
}

func (s *testRenewableStore) GetRenewable(token string) (*RenewableUserSessionData, bool) {
	s.mu.Lock()
	onGet := s.onGet
	rec, ok := s.sessions[token]
	now := time.Now()
	if !ok {
		s.mu.Unlock()
		return nil, false
	}
	if rec.Session.Expires.IsZero() || !now.Before(rec.Session.Expires) ||
		(!rec.AbsoluteExpires.IsZero() && (!now.Before(rec.AbsoluteExpires) || rec.Session.Expires.After(rec.AbsoluteExpires))) {
		delete(s.sessions, token)
		s.mu.Unlock()
		return nil, false
	}
	if rec.AbsoluteExpires.IsZero() {
		s.mu.Unlock()
		return nil, false
	}
	out := cloneRenewableUserSession(rec)
	s.mu.Unlock()
	if onGet != nil {
		onGet()
	}
	return &out, true
}

func (s *testRenewableStore) Consume(token string) (*UserSessionData, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	rec, ok := s.sessions[token]
	delete(s.sessions, token)
	if !ok {
		return nil, false
	}
	out := UserSessionData{Purpose: rec.Session.Purpose, UserID: bytes.Clone(rec.Session.UserID), Expires: rec.Session.Expires}
	return &out, true
}

func (s *testRenewableStore) Delete(token string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.sessions, token)
}

func (s *testRenewableStore) ExtendRenewable(token string, expected RenewableUserSessionData, newExpires time.Time) (SessionRenewalResult, error) {
	s.mu.Lock()
	before := s.beforeExtend
	s.mu.Unlock()
	if before != nil {
		before()
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	if s.extendErr != nil {
		return SessionRenewalInvalid, s.extendErr
	}
	if s.hasForcedResult {
		return s.forceResult, nil
	}
	now := time.Now()
	current, ok := s.sessions[token]
	if !ok {
		return SessionRenewalInvalid, nil
	}
	if !isValidRenewableUserSession(current, now) {
		delete(s.sessions, token)
		return SessionRenewalInvalid, nil
	}
	exp := cloneRenewableUserSession(expected)
	next := newExpires.UTC()
	if exp.Session.Purpose != current.Session.Purpose ||
		!bytes.Equal(exp.Session.UserID, current.Session.UserID) ||
		!exp.AbsoluteExpires.Equal(current.AbsoluteExpires) ||
		next.IsZero() || next.After(current.AbsoluteExpires) || !next.After(exp.Session.Expires) {
		return SessionRenewalInvalid, nil
	}
	if !current.Session.Expires.Equal(exp.Session.Expires) {
		if current.Session.Expires.After(exp.Session.Expires) {
			return SessionRenewalAlreadyExtended, nil
		}
		return SessionRenewalInvalid, nil
	}
	current.Session.Expires = next
	s.sessions[token] = current
	if s.afterExtend != nil {
		s.afterExtend()
	}
	return SessionRenewalExtended, nil
}

type renewableFixture struct {
	p             *Passkey
	users         *MockUserStore
	user          *MockUser
	userID        []byte
	priv          ed25519.PrivateKey
	credID        []byte
	loginSessions *loginReplayStore[webauthn.SessionData]
	sessions      *testRenewableStore
}

func newRenewableFixture(t *testing.T, opts ...Option) *renewableFixture {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)
	key, err := cbor.Marshal(map[int]any{1: 1, 3: -8, -1: 6, -2: []byte(pub)})
	require.NoError(t, err)
	uid, cid := []byte("renew-user"), []byte("renew-credential")
	user := NewMockUser(t)
	user.On("WebAuthnID").Return(uid).Maybe()
	user.On("WebAuthnName").Return("renew-user").Maybe()
	user.On("WebAuthnCredentials").Return([]webauthn.Credential{{
		ID:        cid,
		PublicKey: key,
		Flags:     webauthn.NewCredentialFlags(protocol.FlagUserPresent | protocol.FlagUserVerified),
	}}).Maybe()
	users := NewMockUserStore(t)
	loginSessions := &loginReplayStore[webauthn.SessionData]{data: make(map[string]webauthn.SessionData)}
	sessions := newTestRenewableStore()
	p, err := New(Config{
		WebauthnConfig:           &webauthn.Config{RPID: "example.com", RPDisplayName: "test", RPOrigins: []string{"https://example.com"}},
		UserStore:                users,
		LoginSessionStore:        loginSessions,
		RegistrationSessionStore: NewMockSessionStore[RegistrationSessionData](t),
		UserSessionStore:         sessions,
	}, opts...)
	require.NoError(t, err)
	return &renewableFixture{
		p:             p,
		users:         users,
		user:          user,
		userID:        uid,
		priv:          priv,
		credID:        cid,
		loginSessions: loginSessions,
		sessions:      sessions,
	}
}

func (f *renewableFixture) finishLoginRaw(t *testing.T) *httptest.ResponseRecorder {
	t.Helper()
	f.users.On("GetByName", "renew-user").Return(f.user, nil).Once()
	begin := httptest.NewRecorder()
	f.p.mux.ServeHTTP(begin, withAllowedOrigin(httptest.NewRequest(http.MethodPost, pathLoginBegin, body("username", "renew-user"))))
	require.Equal(t, http.StatusOK, begin.Code)
	loginCookie := requireSingleCookie(t, begin, f.p.cookieSettings.loginSessionName)
	session, ok := f.loginSessions.Get(loginCookie.Value)
	require.True(t, ok)
	client, err := json.Marshal(map[string]string{"type": "webauthn.get", "challenge": session.Challenge, "origin": "https://example.com"})
	require.NoError(t, err)
	rpHash := sha256.Sum256([]byte("example.com"))
	auth := append(append([]byte{}, rpHash[:]...), 5, 0, 0, 0, 0)
	clientHash := sha256.Sum256(client)
	signature := ed25519.Sign(f.priv, append(append([]byte{}, auth...), clientHash[:]...))
	b64 := base64.RawURLEncoding.EncodeToString
	payload, err := json.Marshal(map[string]any{
		"id": b64(f.credID), "rawId": b64(f.credID), "type": "public-key",
		"response": map[string]string{
			"clientDataJSON": b64(client), "authenticatorData": b64(auth),
			"signature": b64(signature), "userHandle": b64(f.userID),
		},
	})
	require.NoError(t, err)
	f.users.On("Get", f.userID).Return(f.user, nil).Once()
	f.users.On("UpdateCredential", f.userID, mock.AnythingOfType("webauthn.Credential")).Return(nil).Once()
	req := withAllowedOrigin(httptest.NewRequest(http.MethodPost, pathLoginFinish, bytes.NewReader(payload)))
	req.AddCookie(loginCookie)
	rec := httptest.NewRecorder()
	f.p.mux.ServeHTTP(rec, req)
	return rec
}

func (f *renewableFixture) login(t *testing.T) *http.Cookie {
	t.Helper()
	rec := f.finishLoginRaw(t)
	require.Equal(t, http.StatusOK, rec.Code)
	for _, c := range rec.Result().Cookies() {
		if c.Name == f.p.cookieSettings.userSessionName {
			return c
		}
	}
	t.Fatal("login response missing user session cookie")
	return nil
}

func (f *renewableFixture) callAuth(cookie *http.Cookie) *httptest.ResponseRecorder {
	handler := f.p.Auth(AuthUserIDKey("user"), nil, Unauthorized)(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	}))
	req := httptest.NewRequest(http.MethodGet, "/private", http.NoBody)
	if cookie != nil {
		req.AddCookie(cookie)
	}
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	return rec
}

func (f *renewableFixture) authAndRenew(cookie *http.Cookie) (bool, *trackingRecorder, error) {
	var renewed bool
	var renewErr error
	renewRec := newTrackingRecorder()
	handler := f.p.Auth(AuthUserIDKey("user"), nil, Unauthorized)(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		renewed, renewErr = f.p.RenewSession(renewRec, r)
	}))
	req := httptest.NewRequest(http.MethodPost, "/write", http.NoBody)
	if cookie != nil {
		req.AddCookie(cookie)
	}
	outer := httptest.NewRecorder()
	handler.ServeHTTP(outer, req)
	return renewed, renewRec, renewErr
}

func requireSingleCookie(t *testing.T, rec interface{ Result() *http.Response }, name string) *http.Cookie {
	t.Helper()
	cookies := rec.Result().Cookies()
	require.Len(t, cookies, 1)
	require.Equal(t, name, cookies[0].Name)
	return cookies[0]
}

func assertNoResponseSideEffects(t *testing.T, rec *trackingRecorder) {
	t.Helper()
	assert.False(t, rec.wroteHeader)
	assert.Empty(t, rec.Header())
	assert.Empty(t, rec.Body.Bytes())
	assert.False(t, rec.Flushed)
}

type trackingRecorder struct {
	*httptest.ResponseRecorder
	wroteHeader bool
}

func newTrackingRecorder() *trackingRecorder {
	return &trackingRecorder{ResponseRecorder: httptest.NewRecorder()}
}

func (r *trackingRecorder) WriteHeader(code int) {
	r.wroteHeader = true
	r.ResponseRecorder.WriteHeader(code)
}

func (r *trackingRecorder) Write(p []byte) (int, error) {
	r.wroteHeader = true
	return r.ResponseRecorder.Write(p)
}

type recordingLogger struct {
	mu     sync.Mutex
	errors []string
}

func (l *recordingLogger) Errorf(format string, v ...any) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.errors = append(l.errors, fmt.Sprintf(format, v...))
}

func (l *recordingLogger) Debugf(string, ...any) {}
func (l *recordingLogger) Infof(string, ...any)  {}
func (l *recordingLogger) Warnf(string, ...any)  {}
