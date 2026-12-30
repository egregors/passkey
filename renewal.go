package passkey

import (
	"bytes"
	"crypto/sha256"
	"crypto/subtle"
	"errors"
	"fmt"
	"math"
	"net/http"
	"reflect"
	"time"
)

type userSessionRenewalSettings struct {
	enabled          bool
	window           time.Duration
	absoluteLifetime time.Duration
}

type authSessionContextKey struct{}

type authenticatedSession struct {
	owner     *Passkey
	tokenHash [sha256.Size]byte
	userIDKey AuthUserIDKey
	snapshot  RenewableUserSessionData
}

const (
	// minRenewableSessionMaxAge leaves at least one full second of latency tolerance
	// before whole-second cookie Max-Age truncation reaches zero.
	minRenewableSessionMaxAge = 2 * time.Second

	// minRenewableSessionWindow guarantees the server renewal window opens strictly
	// before a truncated initial cookie Max-Age expires (since maxAge%time.Second < 1s).
	minRenewableSessionWindow = time.Second

	// maxSessionDuration fits in a signed 32-bit cookie Max-Age (seconds) on all platforms.
	maxSessionDuration = time.Duration(math.MaxInt32) * time.Second
)

func (p *Passkey) validateRenewal() error {
	if !p.renewal.enabled {
		return nil
	}

	maxAge := p.userSessionMaxAgeRaw
	if maxAge < minRenewableSessionMaxAge || maxAge > maxSessionDuration {
		return fmt.Errorf("invalid user session max age")
	}
	if p.renewal.window < minRenewableSessionWindow || p.renewal.window >= maxAge {
		return fmt.Errorf("invalid renewal window")
	}
	if p.renewal.absoluteLifetime <= maxAge || p.renewal.absoluteLifetime > maxSessionDuration {
		return fmt.Errorf("invalid absolute session lifetime")
	}

	rs, ok := p.userSessionStore.(RenewableUserSessionStore)
	if !ok || isNilValue(rs) {
		return errors.New("userSessionStore must implement RenewableUserSessionStore when session renewal is enabled")
	}
	p.renewableUserSessionStore = rs
	return nil
}

// RenewSession conditionally extends the authenticated user session for this request.
//
// Call it only after this Passkey instance's Auth middleware, authorization, and CSRF checks,
// and before writing any HTTP status, headers, or body. Auth alone never extends a deadline.
//
// Return values and side effects:
//   - (true, nil): store committed the extension and the updated cookie was added to w.
//   - (false, nil): no cookie was emitted (outside the window, no gain before the absolute
//     limit, proposed deadline leaves < 1s before expiry, SessionRenewalAlreadyExtended, or
//     post-commit latency left 0 < remaining < 1s while keeping the committed deadline).
//   - ErrSessionRenewalDisabled: renewal is not configured.
//   - ErrInvalidSession: missing, forged, mismatched, revoked, malformed, or expired session
//     (including post-commit remaining <= 0, with no cookie emitted).
//   - ErrSessionRenewalFailed: sanitized backend failure or unknown store result.
//
// RenewSession never writes a status, body, or redirect. See README.md for security caveats
// and RenewableUserSessionStore for the atomic storage contract.
func (p *Passkey) RenewSession(w http.ResponseWriter, r *http.Request) (bool, error) {
	if p == nil || !p.renewal.enabled {
		return false, ErrSessionRenewalDisabled
	}
	if w == nil || r == nil || p.renewableUserSessionStore == nil {
		return false, ErrInvalidSession
	}

	auth, ok := r.Context().Value(authSessionContextKey{}).(authenticatedSession)
	if !ok || auth.owner != p {
		return false, ErrInvalidSession
	}

	sid, err := sessionCookie(r, p.cookieSettings.userSessionName)
	if err != nil || sid.Value == "" {
		return false, ErrInvalidSession
	}
	tokenHash := sha256.Sum256([]byte(sid.Value))
	if subtle.ConstantTimeCompare(tokenHash[:], auth.tokenHash[:]) != 1 {
		return false, ErrInvalidSession
	}

	ctxUserID, ok := UserIDFromCtx(r.Context(), auth.userIDKey)
	if !ok || !bytes.Equal(ctxUserID, auth.snapshot.Session.UserID) {
		return false, ErrInvalidSession
	}

	now := time.Now()
	if !isValidRenewableUserSession(auth.snapshot, now) {
		return false, ErrInvalidSession
	}

	if auth.snapshot.Session.Expires.Sub(now) > p.renewal.window {
		return false, nil
	}

	newExpires := now.Add(p.cookieSettings.userSessionMaxAge).UTC()
	if newExpires.After(auth.snapshot.AbsoluteExpires) {
		newExpires = auth.snapshot.AbsoluteExpires
	}
	if !newExpires.After(auth.snapshot.Session.Expires) {
		return false, nil
	}
	if cookieMaxAgeSeconds(min(newExpires.Sub(now), p.cookieSettings.userSessionMaxAge)) < 1 {
		return false, nil
	}

	expected := cloneRenewableUserSession(auth.snapshot)
	result, err := p.renewableUserSessionStore.ExtendRenewable(sid.Value, expected, newExpires)
	if err != nil {
		return false, ErrSessionRenewalFailed
	}

	switch result {
	case SessionRenewalAlreadyExtended:
		return false, nil
	case SessionRenewalInvalid:
		return false, ErrInvalidSession
	case SessionRenewalExtended:
		after := time.Now()
		if !after.Before(newExpires) {
			return false, ErrInvalidSession
		}
		cookieSecs := cookieMaxAgeSeconds(min(newExpires.Sub(after), p.cookieSettings.userSessionMaxAge))
		if cookieSecs < 1 {
			return false, nil
		}
		p.setSessionCookieSeconds(w, p.cookieSettings.userSessionName, sid.Value, cookieSecs)
		return true, nil
	default:
		return false, ErrSessionRenewalFailed
	}
}

func isValidUserSession(s UserSessionData, now time.Time) bool {
	return s.Purpose == userSessionPurpose &&
		len(s.UserID) > 0 &&
		!s.Expires.IsZero() &&
		now.Before(s.Expires)
}

func isValidRenewableUserSession(s RenewableUserSessionData, now time.Time) bool {
	return isValidUserSession(s.Session, now) &&
		!s.AbsoluteExpires.IsZero() &&
		!s.Session.Expires.After(s.AbsoluteExpires) &&
		now.Before(s.AbsoluteExpires)
}

func cloneRenewableUserSession(s RenewableUserSessionData) RenewableUserSessionData {
	return RenewableUserSessionData{
		Session: UserSessionData{
			Purpose: s.Session.Purpose,
			UserID:  bytes.Clone(s.Session.UserID),
			Expires: s.Session.Expires.UTC(),
		},
		AbsoluteExpires: s.AbsoluteExpires.UTC(),
	}
}

func cookieMaxAgeSeconds(d time.Duration) int {
	if d <= 0 {
		return 0
	}
	secs := d / time.Second
	if secs > math.MaxInt32 {
		return math.MaxInt32
	}
	return int(secs)
}

func isNilValue(v any) bool {
	if v == nil {
		return true
	}
	rv := reflect.ValueOf(v)
	switch rv.Kind() {
	case reflect.Chan, reflect.Func, reflect.Interface, reflect.Map, reflect.Pointer, reflect.Slice:
		return rv.IsNil()
	default:
		return false
	}
}
