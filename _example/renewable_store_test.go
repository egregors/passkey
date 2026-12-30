package main

import (
	"net/http"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/go-webauthn/webauthn/webauthn"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/egregors/passkey/v2"
)

func TestRenewableUserSessionStoreLifecycle(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		base := time.Now().UTC()
		s := NewRenewableUserSessionStore()

		legacyToken, err := s.Create(passkey.UserSessionData{
			Purpose: "passkey:user-session:v1",
			UserID:  []byte("legacy-user"),
			Expires: base.Add(time.Hour),
		})
		require.NoError(t, err)
		gotLegacy, ok := s.Get(legacyToken)
		require.True(t, ok)
		assert.Equal(t, []byte("legacy-user"), gotLegacy.UserID)
		_, ok = s.GetRenewable(legacyToken)
		assert.False(t, ok)
		res, err := s.ExtendRenewable(legacyToken, passkey.RenewableUserSessionData{
			Session:         *gotLegacy,
			AbsoluteExpires: base.Add(4 * time.Hour),
		}, base.Add(2*time.Hour))
		require.NoError(t, err)
		assert.Equal(t, passkey.SessionRenewalInvalid, res)
		assert.True(t, s.sessions[legacyToken].AbsoluteExpires.IsZero())

		uid := []byte("alice")
		_, err = s.CreateRenewable(passkey.RenewableUserSessionData{
			Session:         passkey.UserSessionData{Purpose: "passkey:user-session:v1", UserID: uid, Expires: base},
			AbsoluteExpires: base.Add(time.Hour),
		})
		require.Error(t, err)
		_, err = s.CreateRenewable(passkey.RenewableUserSessionData{
			Session:         passkey.UserSessionData{Purpose: "passkey:user-session:v1", UserID: uid, Expires: base.Add(2 * time.Hour)},
			AbsoluteExpires: base.Add(time.Hour),
		})
		require.Error(t, err)

		orig := passkey.RenewableUserSessionData{
			Session: passkey.UserSessionData{
				Purpose: "passkey:user-session:v1",
				UserID:  uid,
				Expires: base.Add(time.Hour),
			},
			AbsoluteExpires: base.Add(4 * time.Hour),
		}
		token, err := s.CreateRenewable(orig)
		require.NoError(t, err)
		uid[0] = 'X'

		got, ok := s.GetRenewable(token)
		require.True(t, ok)
		assert.Equal(t, []byte("alice"), got.Session.UserID)
		got.Session.UserID[0] = 'Y'
		again, ok := s.GetRenewable(token)
		require.True(t, ok)
		assert.Equal(t, []byte("alice"), again.Session.UserID)

		// Location differences still compare equal by instant.
		loc := time.FixedZone("UTC+2", 2*3600)
		localExpected := *again
		localExpected.Session.Expires = localExpected.Session.Expires.In(loc)
		localExpected.AbsoluteExpires = localExpected.AbsoluteExpires.In(loc)
		time.Sleep(time.Until(base.Add(45 * time.Minute)))
		res, err = s.ExtendRenewable(token, localExpected, base.Add(105*time.Minute))
		require.NoError(t, err)
		assert.Equal(t, passkey.SessionRenewalExtended, res)

		currentRec, ok := s.GetRenewable(token)
		require.True(t, ok)
		for _, tc := range []struct {
			name     string
			expected passkey.RenewableUserSessionData
			next     time.Time
		}{
			{"wrong purpose", passkey.RenewableUserSessionData{Session: passkey.UserSessionData{Purpose: "other", UserID: []byte("alice"), Expires: currentRec.Session.Expires}, AbsoluteExpires: currentRec.AbsoluteExpires}, base.Add(2 * time.Hour)},
			{"wrong user", passkey.RenewableUserSessionData{Session: passkey.UserSessionData{Purpose: "passkey:user-session:v1", UserID: []byte("bob"), Expires: currentRec.Session.Expires}, AbsoluteExpires: currentRec.AbsoluteExpires}, base.Add(2 * time.Hour)},
			{"wrong absolute", passkey.RenewableUserSessionData{Session: passkey.UserSessionData{Purpose: "passkey:user-session:v1", UserID: []byte("alice"), Expires: currentRec.Session.Expires}, AbsoluteExpires: base.Add(5 * time.Hour)}, base.Add(2 * time.Hour)},
			{"past absolute", *currentRec, base.Add(4*time.Hour + time.Second)},
			{"no gain", *currentRec, currentRec.Session.Expires},
			{"shorten", *currentRec, currentRec.Session.Expires.Add(-time.Minute)},
		} {
			gotRes, gotErr := s.ExtendRenewable(token, tc.expected, tc.next)
			require.NoError(t, gotErr, tc.name)
			assert.Equal(t, passkey.SessionRenewalInvalid, gotRes, tc.name)
		}

		// ExtendRenewable consumes no capacity when the store is full.
		for len(s.sessions) < sessionStoreCapacity {
			_, createErr := s.CreateRenewable(passkey.RenewableUserSessionData{
				Session:         passkey.UserSessionData{Purpose: "passkey:user-session:v1", UserID: []byte("filler"), Expires: base.Add(2 * time.Hour)},
				AbsoluteExpires: base.Add(4 * time.Hour),
			})
			require.NoError(t, createErr)
		}
		_, err = s.CreateRenewable(passkey.RenewableUserSessionData{
			Session:         passkey.UserSessionData{Purpose: "passkey:user-session:v1", UserID: []byte("overflow"), Expires: base.Add(2 * time.Hour)},
			AbsoluteExpires: base.Add(4 * time.Hour),
		})
		require.ErrorIs(t, err, passkey.ErrSessionStoreFull)
		res, err = s.ExtendRenewable(token, *currentRec, base.Add(2*time.Hour))
		require.NoError(t, err)
		assert.Equal(t, passkey.SessionRenewalExtended, res)

		time.Sleep(time.Until(base.Add(2 * time.Hour)))
		_, ok = s.GetRenewable(token)
		assert.False(t, ok)
		_, ok = s.sessions[token]
		assert.False(t, ok)
	})
}

func TestRenewableUserSessionStoreConcurrency(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		base := time.Now().UTC()
		s := NewRenewableUserSessionStore()

		token, err := s.CreateRenewable(passkey.RenewableUserSessionData{
			Session: passkey.UserSessionData{
				Purpose: "passkey:user-session:v1",
				UserID:  []byte("alice"),
				Expires: base.Add(60 * time.Minute),
			},
			AbsoluteExpires: base.Add(4 * time.Hour),
		})
		require.NoError(t, err)
		snapshot, ok := s.GetRenewable(token)
		require.True(t, ok)

		time.Sleep(time.Until(base.Add(45 * time.Minute)))

		const workers = 16
		start := make(chan struct{})
		results := make(chan passkey.SessionRenewalResult, workers)
		var wg sync.WaitGroup
		for i := range workers {
			next := base.Add(time.Duration(90+i) * time.Minute)
			wg.Go(func() {
				<-start
				r, rErr := s.ExtendRenewable(token, *snapshot, next)
				assert.NoError(t, rErr)
				results <- r
			})
		}
		close(start)
		wg.Wait()
		close(results)

		extended, already := 0, 0
		for r := range results {
			switch r {
			case passkey.SessionRenewalExtended:
				extended++
			case passkey.SessionRenewalAlreadyExtended:
				already++
			default:
				t.Fatalf("unexpected result %v", r)
			}
		}
		assert.Equal(t, 1, extended)
		assert.Equal(t, workers-1, already)

		snap2, ok := s.GetRenewable(token)
		require.True(t, ok)
		gate := make(chan struct{})
		var dwg sync.WaitGroup
		dwg.Go(func() {
			<-gate
			s.Delete(token)
		})
		dwg.Go(func() {
			<-gate
			_, _ = s.ExtendRenewable(token, *snap2, base.Add(3*time.Hour))
		})
		close(gate)
		dwg.Wait()
		_, ok = s.GetRenewable(token)
		assert.False(t, ok)
		_, ok = s.Get(token)
		assert.False(t, ok)
	})
}

func TestExampleRenewableHTTPFlow(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		const origin = "https://example.com"
		start := time.Now().UTC()
		advanceTo := func(offset time.Duration) {
			time.Sleep(time.Until(start.Add(offset)))
		}

		users := NewUserStore()
		userSessions := NewRenewableUserSessionStore()
		pkey, err := passkey.New(
			passkey.Config{
				WebauthnConfig:           &webauthn.Config{RPDisplayName: "Example", RPID: "example.com", RPOrigins: []string{origin}},
				UserStore:                users,
				LoginSessionStore:        NewSessionStore[webauthn.SessionData](),
				RegistrationSessionStore: NewSessionStore[passkey.RegistrationSessionData](),
				UserSessionStore:         userSessions,
			},
			passkey.WithUserSessionMaxAge(60*time.Minute),
			passkey.WithUserSessionRenewal(30*time.Minute, 4*time.Hour),
		)
		require.NoError(t, err)

		mux := exampleMux(pkey, users)
		mux.Handle("/action", pkey.Auth(userKey, nil, passkey.Unauthorized)(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Method != http.MethodPost || r.Header.Get("Origin") != origin {
				http.Error(w, "forbidden", http.StatusForbidden)
				return
			}
			if _, err := pkey.RenewSession(w, r); err != nil {
				http.Error(w, "renewal failed", http.StatusInternalServerError)
				return
			}
			w.WriteHeader(http.StatusNoContent)
		})))

		client := newTestWebAuthnClient(t, mux, origin, "example.com", []byte("renew-smoke-credential"))
		client.register("alice")

		first := client.login("alice", 1)
		control := client.login("alice", 2)
		second := client.login("alice", 3)
		copied := *first
		origAbs := start.Add(4 * time.Hour)

		advanceTo(35 * time.Minute)
		privRes := client.do(http.MethodGet, "/private", nil, []*http.Cookie{first})
		require.Equal(t, http.StatusOK, privRes.Code)
		assert.Empty(t, privRes.Result().Cookies())
		beforeRenew, ok := userSessions.GetRenewable(first.Value)
		require.True(t, ok)
		assert.Equal(t, start.Add(60*time.Minute), beforeRenew.Session.Expires)
		assert.Equal(t, origAbs, beforeRenew.AbsoluteExpires)

		for _, c := range []*http.Cookie{first, second} {
			actionRes := client.do(http.MethodPost, "/action", nil, []*http.Cookie{c})
			require.Equal(t, http.StatusNoContent, actionRes.Code)
			cookies := actionRes.Result().Cookies()
			require.Len(t, cookies, 1)
			assert.Equal(t, c.Name, cookies[0].Name)
			assert.Equal(t, c.Value, cookies[0].Value)
			assert.True(t, cookies[0].Secure)
			assert.True(t, cookies[0].HttpOnly)
			assert.Equal(t, http.SameSiteLaxMode, cookies[0].SameSite)
			assert.Equal(t, 3600, cookies[0].MaxAge)

			updated, found := userSessions.GetRenewable(c.Value)
			require.True(t, found)
			assert.Equal(t, origAbs, updated.AbsoluteExpires)
			assert.Equal(t, start.Add(95*time.Minute), updated.Session.Expires)
		}

		// Original expiry passes: renewed sessions survive, control expires.
		advanceTo(60 * time.Minute)
		assert.Equal(t, http.StatusOK, client.do(http.MethodGet, "/private", nil, []*http.Cookie{first}).Code)
		assert.Equal(t, http.StatusSeeOther, client.do(http.MethodGet, "/private", nil, []*http.Cookie{control}).Code)
		assert.Equal(t, http.StatusOK, client.do(http.MethodGet, "/private", nil, []*http.Cookie{second}).Code)

		logoutRes := client.do(http.MethodPost, "/logout", nil, []*http.Cookie{first})
		require.Equal(t, http.StatusNoContent, logoutRes.Code)
		assert.Equal(t, http.StatusSeeOther, client.do(http.MethodGet, "/private", nil, []*http.Cookie{&copied}).Code)
		assert.Equal(t, http.StatusOK, client.do(http.MethodGet, "/private", nil, []*http.Cookie{second}).Code)

		for _, step := range []struct {
			at          time.Duration
			wantExpires time.Duration
			wantMaxAge  int
		}{
			{70 * time.Minute, 130 * time.Minute, 3600},
			{105 * time.Minute, 165 * time.Minute, 3600},
			{140 * time.Minute, 200 * time.Minute, 3600},
			{175 * time.Minute, 235 * time.Minute, 3600},
			{210 * time.Minute, 240 * time.Minute, 1800},
		} {
			advanceTo(step.at)
			actionRes := client.do(http.MethodPost, "/action", nil, []*http.Cookie{second})
			require.Equal(t, http.StatusNoContent, actionRes.Code)
			cookies := actionRes.Result().Cookies()
			require.Len(t, cookies, 1)
			assert.Equal(t, step.wantMaxAge, cookies[0].MaxAge)
			updated, found := userSessions.GetRenewable(second.Value)
			require.True(t, found)
			assert.Equal(t, start.Add(step.wantExpires), updated.Session.Expires)
			assert.Equal(t, origAbs, updated.AbsoluteExpires)
		}

		advanceTo(225 * time.Minute)
		noopRes := client.do(http.MethodPost, "/action", nil, []*http.Cookie{second})
		require.Equal(t, http.StatusNoContent, noopRes.Code)
		assert.Empty(t, noopRes.Result().Cookies())

		advanceTo(4*time.Hour - time.Second)
		assert.Equal(t, http.StatusOK, client.do(http.MethodGet, "/private", nil, []*http.Cookie{second}).Code)
		advanceTo(4 * time.Hour)
		assert.Equal(t, http.StatusSeeOther, client.do(http.MethodGet, "/private", nil, []*http.Cookie{second}).Code)
	})
}
