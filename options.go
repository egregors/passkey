package passkey

import (
	"fmt"
	"strings"
	"time"
)

type Option func(*Passkey)

// WithLogger sets the logger for the passkey instance.
func WithLogger(l Logger) Option {
	return func(p *Passkey) {
		if l != nil {
			p.log = l
		}
	}
}

// WithInsecureCookie sets Cookie.Secure to false. This is useful for development. Do not use in production.
func WithInsecureCookie() Option {
	return func(p *Passkey) {
		p.cookieSettings.Secure = false
	}
}

// WithSessionCookieNamePrefix sets custom prefix for names of the session cookies instead of default.
func WithSessionCookieNamePrefix(prefix string) Option {
	return func(p *Passkey) {
		if prefix != "" {
			p.cookieSettings.loginSessionName = camelCaseConcat(prefix, defaultLoginSessionName)
			p.cookieSettings.registrationSessionName = camelCaseConcat(prefix, defaultRegistrationSessionName)
			p.cookieSettings.userSessionName = camelCaseConcat(prefix, defaultUserSessionName)
		}
	}
}

// WithSessionIdleTimeout sets how long an authenticated session may remain inactive.
// Defaults to 30 minutes. It must satisfy grace < rotation < idle < absolute.
func WithSessionIdleTimeout(d time.Duration) Option {
	return setSessionPolicyField(policyFieldIdle, "session idle timeout", d, func(p *SessionPolicy, v time.Duration) {
		p.IdleTimeout = v
	})
}

// WithSessionRotationInterval sets how often active current-token requests rotate the session ID.
// Defaults to 15 minutes. It must satisfy grace < rotation < idle < absolute.
func WithSessionRotationInterval(d time.Duration) Option {
	return setSessionPolicyField(policyFieldRotation, "session rotation interval", d, func(p *SessionPolicy, v time.Duration) {
		p.RotationInterval = v
	})
}

// WithSessionAbsoluteTimeout sets the hard lifetime of an authenticated session from login.
// Defaults to 8 hours. It must satisfy grace < rotation < idle < absolute.
func WithSessionAbsoluteTimeout(d time.Duration) Option {
	return setSessionPolicyField(policyFieldAbsolute, "session absolute timeout", d, func(p *SessionPolicy, v time.Duration) {
		p.AbsoluteTimeout = v
	})
}

// WithSessionGracePeriod sets how long the immediately preceding session ID remains valid after rotation.
// Defaults to 30 seconds. It must satisfy grace < rotation < idle < absolute.
func WithSessionGracePeriod(d time.Duration) Option {
	return setSessionPolicyField(policyFieldGrace, "session grace period", d, func(p *SessionPolicy, v time.Duration) {
		p.GracePeriod = v
	})
}

func setSessionPolicyField(field policyField, name string, d time.Duration, assign func(*SessionPolicy, time.Duration)) Option {
	return func(p *Passkey) {
		if p.setPolicyFields&field != 0 {
			p.recordOptionError(fmt.Errorf("%s specified more than once", name))
			return
		}
		p.setPolicyFields |= field
		if d <= 0 {
			p.recordOptionError(fmt.Errorf("%s must be positive", name))
			return
		}
		assign(&p.sessionPolicy, d)
	}
}

func camelCaseConcat(ws ...string) string {
	if len(ws) == 0 {
		return ""
	}
	if len(ws) == 1 {
		return ws[0]
	}

	invalidChars := []string{" ", "\t", "\n", "\r"}

	sb := strings.Builder{}
	sb.WriteString(strings.ToLower(ws[0]))

	for i := 1; i < len(ws); i++ {
		w := ws[i]

		for _, ch := range invalidChars {
			w = strings.ReplaceAll(w, ch, "")
		}

		if w == "" {
			continue
		}

		fmt.Fprintf(
			&sb,
			"%s%s",
			string(strings.ToUpper(w)[0]),
			strings.ToLower(w)[1:],
		)
	}

	return sb.String()
}
