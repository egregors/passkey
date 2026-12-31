package passkey

import (
	"bytes"
	"context"
	"net/http"
	"net/url"
	"strings"
	"time"
)

type AuthUserIDKey string

// Auth protects active routes, advancing idle expiry at entry (including reads; later handler
// errors do not undo activity) and rotating the bearer ID when due. Put checks such as CSRF
// ahead of Auth where feasible. On rotation, Auth sets Cache-Control: no-store and emits the
// browser-session cookie before onSuccess/next; downstream handlers must preserve no-store.
// Never select Auth vs AuthPassive from client headers or query parameters.
// Nil onFail defaults to Unauthorized; storage errors return 500 without callbacks or redirects.
func (p *Passkey) Auth(userIDKey AuthUserIDKey, onSuccess, onFail http.HandlerFunc) func(next http.Handler) http.Handler {
	return p.auth(SessionAccessActive, userIDKey, onSuccess, onFail)
}

// AuthPassive protects polling and background routes, validating the same session and deadlines
// without updating timestamps, rotating, or emitting cookies (even when rotation is due).
// Never select Auth vs AuthPassive from client headers or query parameters.
// Nil onFail defaults to Unauthorized; storage errors return 500 without callbacks or redirects.
func (p *Passkey) AuthPassive(userIDKey AuthUserIDKey, onSuccess, onFail http.HandlerFunc) func(next http.Handler) http.Handler {
	return p.auth(SessionAccessPassive, userIDKey, onSuccess, onFail)
}

func (p *Passkey) auth(mode SessionAccessMode, userIDKey AuthUserIDKey, onSuccess, onFail http.HandlerFunc) func(next http.Handler) http.Handler {
	if onFail == nil {
		onFail = Unauthorized
	}
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			sid, err := sessionCookie(r, p.cookieSettings.userSessionName)
			if err != nil || !isValidSessionToken(p.cookieSettings.userSessionName, sid.Value) {
				exec(onFail, w, r)

				return
			}

			requestStart := time.Now()
			result, ok, err := p.userSessionStore.Access(sid.Value, mode, p.sessionPolicy)
			if err != nil {
				p.log.Errorf("can't access user session")
				JSONResponse(w, "internal server error", http.StatusInternalServerError)

				return
			}
			if !ok || !p.validateAccessResult(sid.Value, mode, result, requestStart, time.Now()) {
				exec(onFail, w, r)

				return
			}

			if result.Outcome == SessionAccessRotated {
				p.setUserSessionCookie(w, result.NewToken)
			}

			ctx := context.WithValue(r.Context(), userIDKey, bytes.Clone(result.Session.UserID))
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
