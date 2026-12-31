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

// WithSessionIdleTimeout sets how long an authenticated session may remain inactive (default 30m).
func WithSessionIdleTimeout(d time.Duration) Option {
	return func(p *Passkey) { p.setSessionDuration(&p.sessionPolicy.IdleTimeout, "session idle timeout", d) }
}

// WithSessionRotationInterval sets how often active current-token requests rotate the session ID (default 15m).
func WithSessionRotationInterval(d time.Duration) Option {
	return func(p *Passkey) {
		p.setSessionDuration(&p.sessionPolicy.RotationInterval, "session rotation interval", d)
	}
}

// WithSessionAbsoluteTimeout sets the hard session lifetime from login (default 8h).
func WithSessionAbsoluteTimeout(d time.Duration) Option {
	return func(p *Passkey) {
		p.setSessionDuration(&p.sessionPolicy.AbsoluteTimeout, "session absolute timeout", d)
	}
}

// WithSessionGracePeriod sets how long the immediately preceding session ID stays valid after rotation (default 30s).
func WithSessionGracePeriod(d time.Duration) Option {
	return func(p *Passkey) { p.setSessionDuration(&p.sessionPolicy.GracePeriod, "session grace period", d) }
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
