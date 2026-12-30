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

// WithUserSessionMaxAge sets the max age of the user session cookie.
// When WithUserSessionRenewal is enabled, durations shorter than 2 seconds,
// non-positive, or unrepresentable are rejected by New. When renewal is disabled,
// non-positive values retain the default.
func WithUserSessionMaxAge(maxAge time.Duration) Option {
	return func(p *Passkey) {
		p.userSessionMaxAgeRaw = maxAge
		if maxAge > 0 {
			p.cookieSettings.userSessionMaxAge = maxAge
		}
	}
}

// WithUserSessionRenewal enables opt-in bounded renewal for authenticated user sessions.
//
// When remaining lifetime is at or below window and both the current and absolute deadlines
// are still in the future, Passkey.RenewSession can extend the session up to
// min(now + userSessionMaxAge, absoluteDeadline), where absoluteDeadline is fixed at login
// as loginTime + absoluteLifetime.
//
// New validates the final option values regardless of option order:
//   - userSessionMaxAge must be at least 2 seconds and fit in a portable cookie Max-Age;
//   - window must be at least 1 second and strictly shorter than userSessionMaxAge;
//   - absoluteLifetime must be strictly longer than userSessionMaxAge and fit in a portable duration;
//   - Config.UserSessionStore must implement RenewableUserSessionStore.
func WithUserSessionRenewal(window, absoluteLifetime time.Duration) Option {
	return func(p *Passkey) {
		p.renewal = userSessionRenewalSettings{
			enabled:          true,
			window:           window,
			absoluteLifetime: absoluteLifetime,
		}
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
