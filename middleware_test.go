package passkey

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"
	"time"

	"github.com/go-webauthn/webauthn/webauthn"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestAuth(t *testing.T) {
	now := time.Now()
	validResult := func(userID []byte) SessionAccessResult {
		return SessionAccessResult{
			Outcome: SessionAccessCurrent,
			Session: UserSessionData{
				Purpose:           userSessionPurpose,
				UserID:            userID,
				CreatedAt:         now,
				LastActiveAt:      now,
				IdleExpiresAt:     now.Add(defaultSessionIdleTimeout),
				RotateAt:          now.Add(defaultSessionRotationInterval),
				AbsoluteExpiresAt: now.Add(defaultSessionAbsoluteTimeout),
			},
		}
	}
	type args struct {
		userSessionStore func() UserSessionStore
		onSuccess        http.HandlerFunc
		onFail           http.HandlerFunc
		req              func() *http.Request
	}
	tests := []struct {
		name            string
		args            args
		wantStatus      int
		wantExtraHeader func(wH, rH http.Header) bool
	}{
		{
			name: "200: session is valid",
			args: args{
				userSessionStore: func() UserSessionStore {
					store := NewMockUserSessionStore(t)
					store.EXPECT().
						Access("valid", SessionAccessActive, DefaultSessionPolicy()).
						Return(validResult([]byte("42")), true, nil).
						Times(1)

					return store
				},
				onSuccess: nil,
				onFail:    Unauthorized,
				req: func() *http.Request {
					req := httptest.NewRequest(http.MethodGet, "/", http.NoBody)
					req.AddCookie(&http.Cookie{
						Name:  "__Host-" + camelCaseConcat(defaultSessionNamePrefix, defaultUserSessionName),
						Value: "valid",
					})

					return req
				},
			},
			wantStatus: http.StatusOK,
		},
		{
			name: "200: session is valid and onSuccess handler is called",
			args: args{
				userSessionStore: func() UserSessionStore {
					store := NewMockUserSessionStore(t)
					store.EXPECT().
						Access("valid", SessionAccessActive, DefaultSessionPolicy()).
						Return(validResult([]byte("42")), true, nil).
						Times(1)

					return store
				},
				onSuccess: func(w http.ResponseWriter, r *http.Request) {
					// add extra header to request
					r.Header.Add("Cat", "Berik")
				},
				onFail: nil,
				req: func() *http.Request {
					req := httptest.NewRequest(http.MethodGet, "/", http.NoBody)
					req.AddCookie(&http.Cookie{
						Name:  "__Host-" + camelCaseConcat(defaultSessionNamePrefix, defaultUserSessionName),
						Value: "valid",
					})

					return req
				},
			},
			wantStatus: http.StatusOK,
			wantExtraHeader: func(wH, rH http.Header) bool {
				return rH.Get("Cat") == "Berik"
			},
		},
		{
			name: "303: missing session + redirect to target URL",
			args: args{
				userSessionStore: func() UserSessionStore {
					store := NewMockUserSessionStore(t)
					store.EXPECT().
						Access("missing", SessionAccessActive, DefaultSessionPolicy()).
						Return(SessionAccessResult{}, false, nil).
						Times(1)

					return store
				},
				onSuccess: nil,
				onFail: RedirectUnauthorized(url.URL{
					Path: "/login",
				}),
				req: func() *http.Request {
					req := httptest.NewRequest(http.MethodGet, "/", http.NoBody)
					req.AddCookie(&http.Cookie{
						Name:  "__Host-" + camelCaseConcat(defaultSessionNamePrefix, defaultUserSessionName),
						Value: "missing",
					})

					return req
				},
			},
			wantStatus: http.StatusSeeOther,
			wantExtraHeader: func(wH, rH http.Header) bool {
				return wH.Get("Location") == "/login"
			},
		},
		{
			name: "401: missing session cookie",
			args: args{
				userSessionStore: func() UserSessionStore {
					return NewMockUserSessionStore(t)
				},
				onSuccess: nil,
				onFail:    Unauthorized,
				req: func() *http.Request {
					req := httptest.NewRequest(http.MethodGet, "/", http.NoBody)

					return req
				},
			},
			wantStatus: http.StatusUnauthorized,
		},
		{
			name: "401: missing session",
			args: args{
				userSessionStore: func() UserSessionStore {
					store := NewMockUserSessionStore(t)
					store.EXPECT().
						Access("missing", SessionAccessActive, DefaultSessionPolicy()).
						Return(SessionAccessResult{}, false, nil).
						Times(1)

					return store
				},
				onSuccess: nil,
				onFail:    Unauthorized,
				req: func() *http.Request {
					req := httptest.NewRequest(http.MethodGet, "/", http.NoBody)
					req.AddCookie(&http.Cookie{
						Name:  "__Host-" + camelCaseConcat(defaultSessionNamePrefix, defaultUserSessionName),
						Value: "missing",
					})

					return req
				},
			},
			wantStatus: http.StatusUnauthorized,
		},
		{
			name: "401: session expired",
			args: args{
				userSessionStore: func() UserSessionStore {
					store := NewMockUserSessionStore(t)
					store.EXPECT().
						Access("expired", SessionAccessActive, DefaultSessionPolicy()).
						Return(SessionAccessResult{
							Outcome: SessionAccessCurrent,
							Session: UserSessionData{
								Purpose:           userSessionPurpose,
								UserID:            []byte("42"),
								CreatedAt:         now.Add(-2 * time.Hour),
								LastActiveAt:      now.Add(-2 * time.Hour),
								IdleExpiresAt:     now.Add(-time.Hour),
								RotateAt:          now.Add(-time.Hour),
								AbsoluteExpiresAt: now.Add(time.Hour),
							},
						}, true, nil).
						Times(1)

					return store
				},
				onSuccess: nil,
				onFail:    Unauthorized,
				req: func() *http.Request {
					req := httptest.NewRequest(http.MethodGet, "/", http.NoBody)
					req.AddCookie(&http.Cookie{
						Name:  "__Host-" + camelCaseConcat(defaultSessionNamePrefix, defaultUserSessionName),
						Value: "expired",
					})

					return req
				},
			},
			wantStatus: http.StatusUnauthorized,
		},
	}
	for _, tt := range tests {
		p, err := New(
			Config{
				WebauthnConfig: &webauthn.Config{
					RPDisplayName: "Passkey Test",
					RPID:          "localhost",
					RPOrigins:     []string{"localhost"},
				},
				UserStore:                NewMockUserStore(t),
				LoginSessionStore:        NewMockSessionStore[webauthn.SessionData](t),
				RegistrationSessionStore: NewMockSessionStore[RegistrationSessionData](t),
				UserSessionStore:         tt.args.userSessionStore(),
			},
		)
		require.NoError(t, err)
		t.Run(tt.name, func(t *testing.T) {
			handler := p.Auth(
				"pkUserKey",
				tt.args.onSuccess,
				tt.args.onFail,
			)(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.WriteHeader(http.StatusOK)
			}))

			req := tt.args.req()
			resp := httptest.NewRecorder()
			handler.ServeHTTP(resp, req)

			if resp.Code != tt.wantStatus {
				t.Errorf("Auth() = %v, want %v", resp.Code, tt.wantStatus)
			}

			if tt.wantExtraHeader != nil && !tt.wantExtraHeader(resp.Header(), req.Header) {
				t.Errorf("Wrong Header: %v", req.Header)
			}
		})
	}
}

func TestAuthDefaultFailure(t *testing.T) {
	for _, tt := range []struct {
		name    string
		cookies []string
		lookup  bool
	}{
		{"missing cookie", nil, false},
		{"unknown session", []string{"unknown"}, true},
		{"duplicate cookies", []string{"one", "two"}, false},
	} {
		t.Run(tt.name, func(t *testing.T) {
			p := securityPasskey(t)
			if tt.lookup {
				p.userSessionStore.(*MockUserSessionStore).On("Access", "unknown", SessionAccessActive, DefaultSessionPolicy()).Return(SessionAccessResult{}, false, nil).Once()
			}
			succeeded, reached := false, false
			handler := p.Auth("user", func(http.ResponseWriter, *http.Request) {
				succeeded = true
			}, nil)(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
				reached = true
			}))
			req := httptest.NewRequest(http.MethodGet, "/private", http.NoBody)
			for _, token := range tt.cookies {
				req.AddCookie(&http.Cookie{Name: p.cookieSettings.userSessionName, Value: token})
			}
			rec := httptest.NewRecorder()
			handler.ServeHTTP(rec, req)
			assert.Equal(t, http.StatusUnauthorized, rec.Code)
			assert.False(t, succeeded)
			assert.False(t, reached)
			assert.Empty(t, rec.Result().Cookies())
		})
	}
}

func TestAuthCustomFailure(t *testing.T) {
	p := securityPasskey(t)
	failures := 0
	handler := p.Auth("user", nil, func(w http.ResponseWriter, _ *http.Request) {
		failures++
		w.Header().Set("X-Auth-Failure", "custom")
		w.WriteHeader(http.StatusForbidden)
	})(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		t.Error("protected handler ran after rejection")
	}))
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/private", http.NoBody))
	assert.Equal(t, http.StatusForbidden, rec.Code)
	assert.Equal(t, "custom", rec.Header().Get("X-Auth-Failure"))
	assert.Equal(t, 1, failures)
}

func TestRedirectUnauthorized(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name         string
		target       url.URL
		wantStatus   int
		wantLocation string
	}{
		{
			name:         "local path",
			target:       url.URL{Path: "/login", RawQuery: "from=account"},
			wantStatus:   http.StatusSeeOther,
			wantLocation: "/login?from=account",
		},
		{
			name:       "absolute URL",
			target:     url.URL{Scheme: "https", Host: "attacker.example", Path: "/login"},
			wantStatus: http.StatusUnauthorized,
		},
		{
			name:       "network path reference",
			target:     url.URL{Path: "//attacker.example/login"},
			wantStatus: http.StatusUnauthorized,
		},
		{
			name:       "backslash path",
			target:     url.URL{Path: `\\attacker.example/login`},
			wantStatus: http.StatusUnauthorized,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			w := httptest.NewRecorder()
			r := httptest.NewRequest(http.MethodGet, "/private", http.NoBody)

			RedirectUnauthorized(tt.target)(w, r)

			assert.Equal(t, tt.wantStatus, w.Code)
			assert.Equal(t, tt.wantLocation, w.Header().Get("Location"))
		})
	}
}

func TestUserFromContext(t *testing.T) {
	tests := []struct {
		name      string
		ctx       context.Context
		pkUserKey AuthUserIDKey
		wantVal   []byte
		wantOk    bool
	}{
		{
			name:      "empty context",
			ctx:       context.Background(),
			pkUserKey: "pkUserKey",
			wantVal:   nil,
			wantOk:    false,
		},
		{
			name:      "missing key",
			ctx:       context.WithValue(context.Background(), AuthUserIDKey("otherKey"), "value"),
			pkUserKey: "pkUserKey",
			wantVal:   nil,
			wantOk:    false,
		},
		{
			name:      "empty value",
			ctx:       context.WithValue(context.Background(), AuthUserIDKey("pkUserKey"), ""),
			pkUserKey: "pkUserKey",
			wantVal:   nil,
			wantOk:    false,
		},
		{
			name:      "valid value",
			ctx:       context.WithValue(context.Background(), AuthUserIDKey("pkUserKey"), []byte("value")),
			pkUserKey: "pkUserKey",
			wantVal:   []byte("value"),
			wantOk:    true,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			gotVal, gotOk := UserIDFromCtx(tt.ctx, tt.pkUserKey)
			assert.Equalf(t, tt.wantVal, gotVal, "UserIDFromCtx(%v, %v)", tt.ctx, tt.pkUserKey)
			assert.Equalf(t, tt.wantOk, gotOk, "UserIDFromCtx(%v, %v)", tt.ctx, tt.pkUserKey)
		})
	}
}
