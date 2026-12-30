package passkey

import (
	"bytes"
	"context"
	"crypto/sha256"
	"net/http"
	"net/url"
	"strings"
	"time"
)

type AuthUserIDKey string

// Auth adds a valid user session's ID to the context, or calls onFail.
// A nil onFail defaults to Unauthorized.
func (p *Passkey) Auth(userIDKey AuthUserIDKey, onSuccess, onFail http.HandlerFunc) func(next http.Handler) http.Handler {
	if onFail == nil {
		onFail = Unauthorized
	}
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			sid, err := sessionCookie(r, p.cookieSettings.userSessionName)
			if err != nil || sid.Value == "" {
				exec(onFail, w, r)

				return
			}

			ctx := r.Context()
			if p.renewal.enabled {
				if p.renewableUserSessionStore == nil {
					exec(onFail, w, r)

					return
				}
				renewable, ok := p.renewableUserSessionStore.GetRenewable(sid.Value)
				if !ok || renewable == nil || !isValidRenewableUserSession(*renewable, time.Now()) {
					exec(onFail, w, r)

					return
				}
				ctx = context.WithValue(ctx, userIDKey, bytes.Clone(renewable.Session.UserID))
				ctx = context.WithValue(ctx, authSessionContextKey{}, authenticatedSession{
					owner:     p,
					tokenHash: sha256.Sum256([]byte(sid.Value)),
					userIDKey: userIDKey,
					snapshot:  cloneRenewableUserSession(*renewable),
				})
			} else {
				session, ok := p.userSessionStore.Get(sid.Value)
				if !ok || session == nil || !isValidUserSession(*session, time.Now()) {
					exec(onFail, w, r)

					return
				}
				ctx = context.WithValue(ctx, userIDKey, session.UserID)
			}

			r = r.WithContext(ctx)

			exec(onSuccess, w, r)
			next.ServeHTTP(w, r)
		})
	}
}

func exec(handlerFunc http.HandlerFunc, w http.ResponseWriter, r *http.Request) {
	if handlerFunc != nil {
		handlerFunc(w, r)
	}
}

// Unauthorized writes a 401 Unauthorized status code to the response.
func Unauthorized(w http.ResponseWriter, _ *http.Request) {
	w.WriteHeader(http.StatusUnauthorized)
}

// RedirectUnauthorized returns a 303 redirect to a local target, or Unauthorized for an invalid target.
func RedirectUnauthorized(target url.URL) http.HandlerFunc {
	if !isLocalRedirectTarget(target) {
		return Unauthorized
	}

	targetURL := target.String()

	return func(w http.ResponseWriter, r *http.Request) {
		//nolint:gosec // G710: target is validated as a local URL before the closure is created.
		http.Redirect(w, r, targetURL, http.StatusSeeOther)
	}
}

func isLocalRedirectTarget(target url.URL) bool {
	if target.IsAbs() || target.Host != "" || target.User != nil || target.Opaque != "" {
		return false
	}

	// Network-path references (//host/path) and backslashes can be interpreted
	// as cross-origin URLs by user agents even when URL.Scheme is empty.
	return !strings.HasPrefix(target.Path, "//") && !strings.Contains(target.Path, `\`)
}

// UserIDFromCtx returns the user ID from the request context. If the userID is not found, it returns nil and false.
func UserIDFromCtx(ctx context.Context, pkUserKey AuthUserIDKey) ([]byte, bool) {
	if ctx.Value(pkUserKey) == nil {
		return nil, false
	}

	if id, ok := ctx.Value(pkUserKey).([]byte); ok && len(id) > 0 {
		return id, true
	}

	return nil, false
}
