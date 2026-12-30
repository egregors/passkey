package passkey

import (
	"github.com/go-webauthn/webauthn/webauthn"
)

// Logger is a simple logger interface
type Logger interface {
	Errorf(format string, v ...any)
	Debugf(format string, v ...any)
	Infof(format string, v ...any)
	Warnf(format string, v ...any)
}

// User is a user with webauthn credentials
type User interface {
	webauthn.User
}

// NewUser contains the data required to create a new registered user.
type NewUser struct {
	Username   string
	UserID     []byte
	Credential webauthn.Credential
}

// UserStore is a persistent storage for users and credentials.
// Implementations of Create must atomically persist the account and its initial credential,
// preserving the exact UserID handle, and enforcing unique username and user ID.
// Create returns ErrUserAlreadyExists on conflicts; lookups return ErrUserNotFound for missing users.
// Reads and Create return detached snapshots, including credential byte slices.
// Errors may be logged; adapters must not include secrets or session tokens in them.
type UserStore interface {
	Create(u NewUser) (User, error)
	// UpdateCredential atomically updates an existing credential's authentication state.
	// Preserve registration data and other credentials; ignore updates with older counters.
	// Retain previously observed clone warnings.
	// Unknown users and credentials return ErrUserNotFound and ErrCredentialNotFound respectively.
	UpdateCredential(userID []byte, credential webauthn.Credential) error

	Get(userID []byte) (User, error)
	GetByName(username string) (User, error)
}

// SessionStore is a storage for WebAuthn ceremony session data.
// Stores must use distinct key namespaces for each session type and application/tenant scope.
// Create must return a unique, cryptographically random token with at least 128 bits of entropy.
// Serialization must preserve all fields; adapters must not synthesize missing fields.
// Consume must atomically retrieve and delete the session identified by token to prevent replay.
// Get and Consume return (nil, false) for missing or expired records.
// Login and registration handlers consume ceremony sessions before verification, including failed attempts.
// Stores must bound retained records and reclaim expired entries before rejecting new sessions.
// Create returns ErrSessionStoreFull when capacity is exhausted; handlers enforce expiration independently.
type SessionStore[T any] interface {
	Create(data T) (string, error)
	Delete(token string)
	Get(token string) (*T, bool)
	Consume(token string) (*T, bool)
}

// UserSessionStore stores logical authenticated user sessions and bounded previous-ID aliases.
//
// Implementations must isolate authenticated sessions in their own key namespace and application/tenant
// scope, separate from ceremony stores. Create and Access rotation must generate unique, cryptographically
// random bearer tokens with at least 128 bits of entropy, collision-checked against all live current and
// grace tokens, and must clone UserID slices on both write and read.
//
// Create, Access, and Revoke must serialize per logical session and obtain fresh time.Now() inside the
// atomic operation. Do not implement rotation as separate Get/Delete/Create calls, allow partial updates,
// permit stale writes, or resurrect revoked sessions. Adapters should delegate state validation and
// deadline transitions to EvaluateSessionAccess.
//
// Count logical sessions (not grace aliases) toward capacity limits so rotation succeeds at full capacity.
// Bound retained previous-ID aliases to at most one per logical session (never chain aliases), and
// reclaim expired sessions and expired aliases without requiring a background worker.
//
// A previous ID is valid only while now < GraceUntil and the logical session is live. It must never touch
// idle expiry, extend grace, rotate, receive the successor token, or emit cookies, even in active mode.
// Bound GraceUntil by the remaining session lifetime. A copied current ID could win rotation, a copied
// previous ID remains usable during grace, and rotation does not establish fresh user presence.
// If a rotation response is lost, the previous ID expires at GraceUntil and the user must sign in again.
//
// Revoke must be idempotent and return nil for missing, already revoked, or expired tokens. Revoking
// either the current ID or a still-valid previous ID must atomically remove the entire logical session and
// all its aliases. An expired previous ID must never revoke the current logical session.
//
// Return ErrSessionStoreFull from Create when logical-session capacity is exhausted. Never include secrets
// or session tokens in returned errors.
//
// See https://cheatsheetseries.owasp.org/cheatsheets/Session_Management_Cheat_Sheet.html#session-expiration
// and https://pages.nist.gov/800-63-4/sp800-63b/session/.
type UserSessionStore interface {
	Create(data UserSessionData) (string, error)
	Access(token string, mode SessionAccessMode, policy SessionPolicy) (SessionAccessResult, bool, error)
	Revoke(token string) error
}
