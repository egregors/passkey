package main

import (
	"errors"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/egregors/passkey/v3"
)

func TestUserSessionStoreCapacityAndAliasCleanup(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		store := NewUserSessionStore()
		policy := passkey.DefaultSessionPolicy()
		tokens := make([]string, sessionStoreCapacity)

		for i := range sessionStoreCapacity {
			s, err := passkey.NewUserSession([]byte("user"), time.Now(), policy)
			require.NoError(t, err)
			tok, err := store.Create(s)
			require.NoError(t, err)
			tokens[i] = tok
		}

		// Store is full at capacity logical sessions.
		extra, err := passkey.NewUserSession([]byte("extra"), time.Now(), policy)
		require.NoError(t, err)
		_, err = store.Create(extra)
		require.ErrorIs(t, err, passkey.ErrSessionStoreFull)

		// Rotation succeeds at full capacity for all sessions; aliases do not count against capacity.
		time.Sleep(policy.RotationInterval)
		rotated := make([]string, sessionStoreCapacity)
		for i, tok := range tokens {
			res, ok, accErr := store.Access(tok, passkey.SessionAccessActive, policy)
			require.NoError(t, accErr)
			require.True(t, ok)
			require.Equal(t, passkey.SessionAccessRotated, res.Outcome)
			rotated[i] = res.NewToken
		}
		assert.Len(t, store.sessions, sessionStoreCapacity)
		assert.Len(t, store.tokens, 2*sessionStoreCapacity)

		// Second rotation never chains aliases: old tokens are evicted so map stays capped at 2*capacity.
		time.Sleep(policy.RotationInterval)
		rotated2 := make([]string, sessionStoreCapacity)
		for i, tok := range rotated {
			res, ok, accErr := store.Access(tok, passkey.SessionAccessActive, policy)
			require.NoError(t, accErr)
			require.True(t, ok)
			require.Equal(t, passkey.SessionAccessRotated, res.Outcome)
			_, exists := store.tokens[tokens[i]]
			assert.False(t, exists)
			rotated2[i] = res.NewToken
		}
		assert.Len(t, store.sessions, sessionStoreCapacity)
		assert.Len(t, store.tokens, 2*sessionStoreCapacity)

		// Immediately preceding token works 1ns before grace expiry, fails and is reclaimed at equality.
		time.Sleep(policy.GracePeriod - time.Nanosecond)
		res, ok, err := store.Access(rotated[0], passkey.SessionAccessPassive, policy)
		require.NoError(t, err)
		require.True(t, ok)
		assert.Equal(t, passkey.SessionAccessGrace, res.Outcome)

		time.Sleep(time.Nanosecond)
		_, ok, err = store.Access(rotated[0], passkey.SessionAccessPassive, policy)
		require.NoError(t, err)
		assert.False(t, ok)
		_, exists := store.tokens[rotated[0]]
		assert.False(t, exists)
		_, ok, err = store.Access(rotated2[0], passkey.SessionAccessPassive, policy)
		require.NoError(t, err)
		assert.True(t, ok)

		// Reclaim expired aliases and expired sessions on Create without a background worker.
		time.Sleep(policy.IdleTimeout)
		fresh, err := passkey.NewUserSession([]byte("extra"), time.Now(), policy)
		require.NoError(t, err)
		tok, err := store.Create(fresh)
		require.NoError(t, err)
		assert.NotEmpty(t, tok)
		assert.Len(t, store.sessions, 1)
		assert.Len(t, store.tokens, 1)
	})
}

func TestUserSessionStoreTokenFailuresAndDetachedIdentity(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		store := NewUserSessionStore()
		policy := passkey.DefaultSessionPolicy()

		id := []byte("alice")
		s, err := passkey.NewUserSession(id, time.Now(), policy)
		require.NoError(t, err)
		id[0] = 'x'
		tokenA, err := store.Create(s)
		require.NoError(t, err)
		s.UserID[0] = 'y'

		// Entropy failure, empty token, collision recovery, and retry exhaustion via allocateUniqueToken.
		_, err = allocateUniqueToken(store.tokens, func() (string, error) { return "", errors.New("rng down") })
		require.Error(t, err)
		_, err = allocateUniqueToken(store.tokens, func() (string, error) { return "", nil })
		require.Error(t, err)
		attempts := 0
		tok, err := allocateUniqueToken(store.tokens, func() (string, error) {
			attempts++
			if attempts == 1 {
				return tokenA, nil
			}
			return "unique-token", nil
		})
		require.NoError(t, err)
		assert.Equal(t, "unique-token", tok)
		assert.Equal(t, 2, attempts)
		_, err = allocateUniqueToken(store.tokens, func() (string, error) { return tokenA, nil })
		require.Error(t, err)

		// Detached identity bytes on both Access rotation and passive read.
		time.Sleep(policy.RotationInterval)
		res, ok, err := store.Access(tokenA, passkey.SessionAccessActive, policy)
		require.NoError(t, err)
		require.True(t, ok)
		assert.Equal(t, passkey.SessionAccessRotated, res.Outcome)
		assert.Equal(t, []byte("alice"), res.Session.UserID)
		res.Session.UserID[0] = 'z'

		check, ok, err := store.Access(res.NewToken, passkey.SessionAccessPassive, policy)
		require.NoError(t, err)
		require.True(t, ok)
		assert.Equal(t, []byte("alice"), check.Session.UserID)
	})
}

func TestUserSessionStoreConcurrentRotationAndRevoke(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		store := NewUserSessionStore()
		policy := passkey.DefaultSessionPolicy()
		s, err := passkey.NewUserSession([]byte("alice"), time.Now(), policy)
		require.NoError(t, err)
		tokenA, err := store.Create(s)
		require.NoError(t, err)

		time.Sleep(policy.RotationInterval)

		type accessOutcome struct {
			res passkey.SessionAccessResult
			ok  bool
			err error
		}
		const workers = 16
		start := make(chan struct{})
		outcomes := make(chan accessOutcome, workers)
		var wg sync.WaitGroup
		for range workers {
			wg.Go(func() {
				<-start
				res, ok, accErr := store.Access(tokenA, passkey.SessionAccessActive, policy)
				outcomes <- accessOutcome{res: res, ok: ok, err: accErr}
			})
		}
		close(start)
		wg.Wait()
		close(outcomes)

		rotated := 0
		var nextToken string
		for out := range outcomes {
			require.NoError(t, out.err)
			require.True(t, out.ok)
			switch out.res.Outcome {
			case passkey.SessionAccessRotated:
				rotated++
				nextToken = out.res.NewToken
			case passkey.SessionAccessGrace:
				assert.Empty(t, out.res.NewToken)
			default:
				t.Fatalf("unexpected outcome: %v", out.res.Outcome)
			}
		}
		assert.Equal(t, 1, rotated)
		require.NotEmpty(t, nextToken)

		// Valid previous ID revokes both aliases atomically.
		require.NoError(t, store.Revoke(tokenA))
		_, ok, err := store.Access(nextToken, passkey.SessionAccessPassive, policy)
		require.NoError(t, err)
		assert.False(t, ok)
		assert.Empty(t, store.sessions)
		assert.Empty(t, store.tokens)
	})
}
