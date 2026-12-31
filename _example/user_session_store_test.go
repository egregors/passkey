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

func TestUserSessionStoreCapacityAliasCleanupAndRevoke(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		store := NewUserSessionStore()
		policy := passkey.DefaultSessionPolicy()
		tokens := make([]string, sessionStoreCapacity)

		for i := range sessionStoreCapacity {
			s, err := passkey.NewUserSession([]byte("user"), time.Now(), policy)
			require.NoError(t, err)
			tokens[i], err = store.Create(s)
			require.NoError(t, err)
		}
		extra, err := passkey.NewUserSession([]byte("extra"), time.Now(), policy)
		require.NoError(t, err)
		_, err = store.Create(extra)
		require.ErrorIs(t, err, passkey.ErrSessionStoreFull)

		// Rotate twice at full capacity: aliases do not count against capacity and never chain.
		rotateAll := func(prev []string) []string {
			time.Sleep(policy.RotationInterval)
			next := make([]string, len(prev))
			for i, tok := range prev {
				res, ok, accErr := store.Access(tok, passkey.SessionAccessActive, policy)
				require.NoError(t, accErr)
				require.True(t, ok)
				require.Equal(t, passkey.SessionAccessRotated, res.Outcome)
				next[i] = res.NewToken
			}
			assert.Len(t, store.tokens, 2*sessionStoreCapacity)
			return next
		}
		first := rotateAll(tokens)
		second := rotateAll(first)
		_, exists := store.tokens[tokens[0]]
		assert.False(t, exists)

		// Expired previous alias passed directly to Revoke must not kill the current session.
		time.Sleep(policy.GracePeriod)
		require.NoError(t, store.Revoke(first[0]))
		_, exists = store.tokens[first[0]]
		assert.False(t, exists)
		_, ok, err := store.Access(second[0], passkey.SessionAccessPassive, policy)
		require.NoError(t, err)
		assert.True(t, ok)

		// Create lazily sweeps expired sessions and aliases.
		time.Sleep(policy.IdleTimeout)
		fresh, err := passkey.NewUserSession([]byte("extra"), time.Now(), policy)
		require.NoError(t, err)
		tok, err := store.Create(fresh)
		require.NoError(t, err)
		assert.NotEmpty(t, tok)
		assert.Len(t, store.tokens, 1)
	})
}

func TestUserSessionStoreTokensAndDetachedIdentity(t *testing.T) {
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

		_, err = allocateUniqueToken(store.tokens, func() (string, error) { return "", errors.New("rng") })
		require.Error(t, err)
		_, err = allocateUniqueToken(store.tokens, func() (string, error) { return "", nil })
		require.Error(t, err)
		attempts := 0
		tok, err := allocateUniqueToken(store.tokens, func() (string, error) {
			attempts++
			if attempts == 1 {
				return tokenA, nil
			}
			return "unique", nil
		})
		require.NoError(t, err)
		assert.Equal(t, "unique", tok)
		_, err = allocateUniqueToken(store.tokens, func() (string, error) { return tokenA, nil })
		require.Error(t, err)

		time.Sleep(policy.RotationInterval)
		res, ok, err := store.Access(tokenA, passkey.SessionAccessActive, policy)
		require.NoError(t, err)
		require.True(t, ok)
		assert.Equal(t, []byte("alice"), res.Session.UserID)
		res.Session.UserID[0] = 'z'
		check, ok, err := store.Access(res.NewToken, passkey.SessionAccessPassive, policy)
		require.NoError(t, err)
		require.True(t, ok)
		assert.Equal(t, []byte("alice"), check.Session.UserID)

		// Invalid caller mode/policy returns an error without deleting a healthy session.
		_, _, err = store.Access(res.NewToken, 0, policy)
		require.Error(t, err)
		_, _, err = store.Access(res.NewToken, passkey.SessionAccessActive, passkey.SessionPolicy{})
		require.Error(t, err)
		_, ok, err = store.Access(res.NewToken, passkey.SessionAccessPassive, policy)
		require.NoError(t, err)
		assert.True(t, ok)
	})
}

func TestUserSessionStoreConcurrentRotationAndRevoke(t *testing.T) {
	policy := passkey.DefaultSessionPolicy()
	type outcome struct {
		res passkey.SessionAccessResult
		ok  bool
		err error
	}
	run := func(t *testing.T, withRevoke bool) {
		t.Helper()
		store := NewUserSessionStore()
		s, err := passkey.NewUserSession([]byte("alice"), time.Now().Add(-policy.RotationInterval), policy)
		require.NoError(t, err)
		tokenA, err := store.Create(s)
		require.NoError(t, err)

		const workers = 16
		start := make(chan struct{})
		out := make(chan outcome, workers)
		revokeErr := make(chan error, 1)
		var wg sync.WaitGroup
		for range workers {
			wg.Go(func() {
				<-start
				res, ok, accErr := store.Access(tokenA, passkey.SessionAccessActive, policy)
				out <- outcome{res, ok, accErr}
			})
		}
		if withRevoke {
			wg.Go(func() {
				<-start
				revokeErr <- store.Revoke(tokenA)
			})
		}
		close(start)
		wg.Wait()
		close(out)

		rotated, grace := 0, 0
		var nextToken string
		for item := range out {
			require.NoError(t, item.err)
			if !item.ok {
				continue
			}
			if item.res.Outcome == passkey.SessionAccessRotated {
				rotated++
				nextToken = item.res.NewToken
			} else {
				grace++
				assert.Equal(t, passkey.SessionAccessGrace, item.res.Outcome)
				assert.Empty(t, item.res.NewToken)
			}
		}
		if withRevoke {
			require.NoError(t, <-revokeErr)
			assert.LessOrEqual(t, rotated, 1)
		} else {
			assert.Equal(t, 1, rotated)
			assert.Equal(t, workers-1, grace)
			require.NoError(t, store.Revoke(tokenA))
		}
		if nextToken != "" {
			_, ok, accErr := store.Access(nextToken, passkey.SessionAccessPassive, policy)
			require.NoError(t, accErr)
			assert.False(t, ok)
		}
		assert.Empty(t, store.tokens)
	}
	t.Run("rotation only then revoke via previous ID", func(t *testing.T) { run(t, false) })
	t.Run("simultaneous rotation and revoke", func(t *testing.T) { run(t, true) })
}
