package main

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/go-webauthn/webauthn/webauthn"
	"github.com/stretchr/testify/require"

	"github.com/egregors/passkey/v2"
)

func TestPrivateHandler(t *testing.T) {
	for _, tc := range []struct {
		name   string
		user   passkey.User
		err    error
		withID bool
		status int
		body   string
	}{
		{name: "no identity", status: http.StatusUnauthorized, body: "No user found"},
		{name: "deleted user", withID: true, err: fmt.Errorf("lookup: %w", passkey.ErrUserNotFound), status: http.StatusUnauthorized, body: "No user found"},
		{name: "storage failure", withID: true, err: errors.New("private backend diagnostic"), status: http.StatusInternalServerError, body: "Internal server error"},
		{name: "nil user", withID: true, status: http.StatusInternalServerError, body: "Internal server error"},
		{name: "escaped name", withID: true, user: &User{Name: "<alice>"}, status: http.StatusOK, body: "Hi, &lt;alice&gt;!"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			users := passkey.NewMockUserStore(t)
			r := httptest.NewRequest(http.MethodGet, "/private", http.NoBody)
			if tc.withID {
				users.EXPECT().Get([]byte("user")).Return(tc.user, tc.err)
				r = r.WithContext(context.WithValue(r.Context(), userKey, []byte("user")))
			}
			w := httptest.NewRecorder()
			privateHandler(users).ServeHTTP(w, r)
			if w.Code != tc.status || !strings.Contains(w.Body.String(), tc.body) {
				t.Fatalf("got %d %s", w.Code, w.Body.String())
			}
			if strings.Contains(w.Body.String(), "private backend diagnostic") {
				t.Fatal("leaked storage diagnostic")
			}
		})
	}
}

func TestExampleRegistrationLoginPrivateLogout(t *testing.T) {
	const origin = "https://example.com"
	users := NewUserStore()
	pkey, err := passkey.New(passkey.Config{
		WebauthnConfig:           &webauthn.Config{RPDisplayName: "Example", RPID: "example.com", RPOrigins: []string{origin}},
		UserStore:                users,
		LoginSessionStore:        NewSessionStore[webauthn.SessionData](),
		RegistrationSessionStore: NewSessionStore[passkey.RegistrationSessionData](),
		UserSessionStore:         NewSessionStore[passkey.UserSessionData](),
	})
	require.NoError(t, err)

	client := newTestWebAuthnClient(t, exampleMux(pkey, users), origin, "example.com", []byte("smoke-credential"))
	client.register("alice")
	require.Equal(t, http.StatusSeeOther, client.do(http.MethodGet, "/private", nil, nil).Code)

	session := client.login("alice", 1)
	w := client.do(http.MethodGet, "/private", nil, []*http.Cookie{session})
	require.Equal(t, http.StatusOK, w.Code)
	require.Contains(t, w.Body.String(), "Hi, alice!")

	user, err := users.GetByName("alice")
	require.NoError(t, err)
	credentials := user.WebAuthnCredentials()
	require.Len(t, credentials, 1)
	require.Equal(t, uint32(1), credentials[0].Authenticator.SignCount)

	users.mu.Lock()
	delete(users.users, "alice")
	users.mu.Unlock()
	require.Equal(t, http.StatusUnauthorized, client.do(http.MethodGet, "/private", nil, []*http.Cookie{session}).Code)

	logout := client.do(http.MethodPost, "/logout", nil, []*http.Cookie{session})
	require.Equal(t, http.StatusNoContent, logout.Code)
	cookies := logout.Result().Cookies()
	require.Len(t, cookies, 1)
	require.Negative(t, cookies[0].MaxAge)
	require.Equal(t, http.StatusSeeOther, client.do(http.MethodGet, "/private", nil, nil).Code)
}
