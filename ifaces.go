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

// UserSessionStore stores logical authenticated sessions and at most one previous-ID grace alias each.
//
// Isolate sessions from ceremony stores and other tenants. Generate unique cryptographic tokens
// (>=128 bits entropy), collision-checked against all live current and grace tokens, and clone UserID
// on write and read. Serialize Create, Access, and Revoke per logical session using fresh time.Now()
// inside the atomic operation and delegate transitions to EvaluateSessionAccess (no Get/Delete/Create
// rotation, partial updates, stale writes, or resurrection).
//
// Count logical sessions (not grace aliases) toward capacity, return ErrSessionStoreFull when full,
// never chain aliases, and reclaim expired sessions and aliases lazily without background workers.
// Previous IDs are valid only while now < GraceUntil and must never renew, rotate, extend grace, or
// disclose the successor token. Access returns (zero, false, nil) for missing, invalid, or expired
// records; non-nil errors are reserved for backend/entropy failures. Revoke must be idempotent,
// return nil for missing or already-revoked tokens, delete the entire logical session for a current
// or still-valid previous ID, and ignore expired previous IDs. Never include secrets or tokens in errors.
//
// Tradeoff: a copied current ID can win rotation, a copied previous ID works during grace, rotation
// does not prove fresh user presence, and a lost rotation response requires signing in again after grace.
// See https://cheatsheetseries.owasp.org/cheatsheets/Session_Management_Cheat_Sheet.html#session-expiration
// and https://pages.nist.gov/800-63-4/sp800-63b/session/.
type UserSessionStore interface {
	Create(data UserSessionData) (string, error)
	Access(token string, mode SessionAccessMode, policy SessionPolicy) (SessionAccessResult, bool, error)
	Revoke(token string) error
}
