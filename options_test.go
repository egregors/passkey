package passkey

import (
	"math"
	"testing"
	"time"

	"github.com/go-webauthn/webauthn/webauthn"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestWithLogger(t *testing.T) {
	p := &Passkey{}
	setupDefaultOptions(p)

	defaultLogger := p.log
	customLogger := NewMockLogger(t)

	tests := []struct {
		name string
		l    Logger
		want Logger
	}{
		{
			name: "err: nil (default logger should be used)",
			l:    nil,
			want: defaultLogger,
		},
		{
			name: "succ: custom logger",
			l:    customLogger,
			want: customLogger,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			opt := WithLogger(tt.l)
			opt(p)

			assert.Equal(t, tt.want, p.log)
		})
	}
}

func Test_camelCaseConcat(t *testing.T) {
	tests := []struct {
		name string
		ws   []string
		want string
	}{
		{
			name: "empty",
			ws:   []string{},
			want: "",
		},
		{
			name: "single",
			ws:   []string{"hello"},
			want: "hello",
		},
		{
			name: "multiple",
			ws:   []string{"hello", "world"},
			want: "helloWorld",
		},
		{
			name: "multiple with empty",
			ws:   []string{"hello", "", "world"},
			want: "helloWorld",
		},
		{
			name: "multiple with space",
			ws:   []string{"hello", "world", " ", "how", "   ", "are", "you"},
			want: "helloWorldHowAreYou",
		},
		{
			name: "multiple with tabs",
			ws:   []string{"hello", "world", "\t", "how", "are", "you"},
			want: "helloWorldHowAreYou",
		},
		{
			name: "multiple with newlines",
			ws:   []string{"hello", "world", "\n", "how", "are", "you"},
			want: "helloWorldHowAreYou",
		},
		{
			name: "multiple with mixed",
			ws:   []string{"hello", "world", " ", "\t", "\n", "how", "are", "you"},
			want: "helloWorldHowAreYou",
		},
		{
			name: "multiple with mixed cases",
			ws:   []string{"HeLLo", "woRld", "How", "are", "yOu"},
			want: "helloWorldHowAreYou",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			assert.Equalf(t, tt.want, camelCaseConcat(tt.ws...), "camelCaseConcat(%v)", tt.ws)
		})
	}
}

func TestWithInsecureCookie(t *testing.T) {
	// init without insecure cookie
	p, err := New(
		Config{
			WebauthnConfig: &webauthn.Config{
				RPDisplayName: "Passkey Example",
				RPID:          "localhost",
				RPOrigins:     []string{"localhost:8080"},
			},
			UserStore:                NewMockUserStore(t),
			LoginSessionStore:        NewMockSessionStore[webauthn.SessionData](t),
			RegistrationSessionStore: NewMockSessionStore[RegistrationSessionData](t),
			UserSessionStore:         NewMockUserSessionStore(t),
		},
	)
	require.NoError(t, err)
	assert.True(t, p.cookieSettings.Secure)

	// init with insecure cookie
	p, err = New(
		Config{
			WebauthnConfig: &webauthn.Config{
				RPDisplayName: "Passkey Example",
				RPID:          "localhost",
				RPOrigins:     []string{"localhost:8080"},
			},
			UserStore:                NewMockUserStore(t),
			LoginSessionStore:        NewMockSessionStore[webauthn.SessionData](t),
			RegistrationSessionStore: NewMockSessionStore[RegistrationSessionData](t),
			UserSessionStore:         NewMockUserSessionStore(t),
		},
		WithInsecureCookie(),
	)
	require.NoError(t, err)
	assert.False(t, p.cookieSettings.Secure)
}

func TestWithSessionCookieNamePrefix(t *testing.T) {
	tests := []struct {
		name                        string
		prefix                      string
		wantErr                     bool
		wantLoginSessionName        string
		wantRegistrationSessionName string
		wantUserSessionName         string
	}{
		{
			name:                        "empty: default prefix will be used",
			prefix:                      "",
			wantLoginSessionName:        "__Host-pkLsid",
			wantRegistrationSessionName: "__Host-pkRsid",
			wantUserSessionName:         "__Host-pkUsid",
		},
		{
			name:                        "custom prefix",
			prefix:                      "custom",
			wantLoginSessionName:        "__Host-customLsid",
			wantRegistrationSessionName: "__Host-customRsid",
			wantUserSessionName:         "__Host-customUsid",
		},
		{
			name:    "custom prefix with space and multiple words",
			prefix:  "custom prefix",
			wantErr: true,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			p, err := New(
				Config{
					WebauthnConfig: &webauthn.Config{
						RPDisplayName: "Passkey Example",
						RPID:          "localhost",
						RPOrigins:     []string{"localhost:8080"},
					},
					UserStore:                NewMockUserStore(t),
					LoginSessionStore:        NewMockSessionStore[webauthn.SessionData](t),
					RegistrationSessionStore: NewMockSessionStore[RegistrationSessionData](t),
					UserSessionStore:         NewMockUserSessionStore(t),
				},
				WithSessionCookieNamePrefix(tt.prefix),
			)
			if tt.wantErr {
				require.Error(t, err)
				return
			}
			require.NoError(t, err)
			assert.Equalf(t, tt.wantLoginSessionName, p.cookieSettings.loginSessionName, "WithSessionCookieNamePrefix(%v)", tt.prefix)
			assert.Equalf(t, tt.wantRegistrationSessionName, p.cookieSettings.registrationSessionName, "WithSessionCookieNamePrefix(%v)", tt.prefix)
			assert.Equalf(t, tt.wantUserSessionName, p.cookieSettings.userSessionName, "WithSessionCookieNamePrefix(%v)", tt.prefix)
		})
	}
}

func TestSessionPolicyOptions(t *testing.T) {
	newCfg := func(t *testing.T) Config {
		t.Helper()
		return Config{
			WebauthnConfig: &webauthn.Config{
				RPDisplayName: "Passkey Example",
				RPID:          "localhost",
				RPOrigins:     []string{"localhost:8080"},
			},
			UserStore:                NewMockUserStore(t),
			LoginSessionStore:        NewMockSessionStore[webauthn.SessionData](t),
			RegistrationSessionStore: NewMockSessionStore[RegistrationSessionData](t),
			UserSessionStore:         NewMockUserSessionStore(t),
		}
	}

	t.Run("defaults", func(t *testing.T) {
		p, err := New(newCfg(t))
		require.NoError(t, err)
		assert.Equal(t, SessionPolicy{
			IdleTimeout:      30 * time.Minute,
			RotationInterval: 15 * time.Minute,
			AbsoluteTimeout:  8 * time.Hour,
			GracePeriod:      30 * time.Second,
		}, p.sessionPolicy)
	})

	t.Run("valid regardless of option order", func(t *testing.T) {
		want := SessionPolicy{
			GracePeriod:      5 * time.Second,
			RotationInterval: time.Minute,
			IdleTimeout:      5 * time.Minute,
			AbsoluteTimeout:  time.Hour,
		}
		for _, opts := range [][]Option{
			{
				WithSessionGracePeriod(want.GracePeriod),
				WithSessionRotationInterval(want.RotationInterval),
				WithSessionIdleTimeout(want.IdleTimeout),
				WithSessionAbsoluteTimeout(want.AbsoluteTimeout),
			},
			{
				WithSessionAbsoluteTimeout(want.AbsoluteTimeout),
				WithSessionIdleTimeout(want.IdleTimeout),
				WithSessionRotationInterval(want.RotationInterval),
				WithSessionGracePeriod(want.GracePeriod),
			},
			{
				WithSessionIdleTimeout(want.IdleTimeout),
				WithSessionGracePeriod(want.GracePeriod),
				WithSessionAbsoluteTimeout(want.AbsoluteTimeout),
				WithSessionRotationInterval(want.RotationInterval),
			},
		} {
			p, err := New(newCfg(t), opts...)
			require.NoError(t, err)
			assert.Equal(t, want, p.sessionPolicy)
		}
	})

	for _, tt := range []struct {
		name string
		opts []Option
	}{
		{"nil option", []Option{nil}},
		{"zero grace", []Option{WithSessionGracePeriod(0)}},
		{"negative grace", []Option{WithSessionGracePeriod(-time.Second)}},
		{"zero rotation", []Option{WithSessionRotationInterval(0)}},
		{"negative rotation", []Option{WithSessionRotationInterval(-time.Minute)}},
		{"zero idle", []Option{WithSessionIdleTimeout(0)}},
		{"negative idle", []Option{WithSessionIdleTimeout(-time.Minute)}},
		{"zero absolute", []Option{WithSessionAbsoluteTimeout(0)}},
		{"negative absolute", []Option{WithSessionAbsoluteTimeout(-time.Hour)}},
		{"grace equals rotation", []Option{WithSessionGracePeriod(15 * time.Minute)}},
		{"grace exceeds rotation", []Option{WithSessionGracePeriod(16 * time.Minute)}},
		{"rotation equals idle", []Option{WithSessionRotationInterval(30 * time.Minute)}},
		{"rotation exceeds idle", []Option{WithSessionRotationInterval(31 * time.Minute)}},
		{"idle equals absolute", []Option{WithSessionIdleTimeout(8 * time.Hour)}},
		{"idle exceeds absolute", []Option{WithSessionIdleTimeout(9 * time.Hour)}},
		{"unrepresentable max duration", []Option{WithSessionAbsoluteTimeout(time.Duration(math.MaxInt64))}},
		{"duplicate valid idle", []Option{WithSessionIdleTimeout(20 * time.Minute), WithSessionIdleTimeout(25 * time.Minute)}},
		{"invalid then valid idle", []Option{WithSessionIdleTimeout(0), WithSessionIdleTimeout(25 * time.Minute)}},
		{"valid then invalid idle", []Option{WithSessionIdleTimeout(25 * time.Minute), WithSessionIdleTimeout(-time.Minute)}},
		{"duplicate grace", []Option{WithSessionGracePeriod(10 * time.Second), WithSessionGracePeriod(10 * time.Second)}},
		{"duplicate rotation", []Option{WithSessionRotationInterval(10 * time.Minute), WithSessionRotationInterval(10 * time.Minute)}},
		{"duplicate absolute", []Option{WithSessionAbsoluteTimeout(4 * time.Hour), WithSessionAbsoluteTimeout(4 * time.Hour)}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			_, err := New(newCfg(t), tt.opts...)
			require.Error(t, err)
		})
	}

	t.Run("typed nil user session store rejected", func(t *testing.T) {
		var nilStore *MockUserSessionStore
		cfg := newCfg(t)
		cfg.UserSessionStore = nilStore
		_, err := New(cfg)
		require.Error(t, err)
	})
}
