package passkey

import (
	"time"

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

// SessionStore is a storage for session data.
// Stores must use distinct key namespaces for each session type and application/tenant scope.
// Create must return a unique, cryptographically random token with at least 128 bits of entropy.
// Serialization must preserve all fields, including Purpose; adapters must not synthesize missing fields.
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

// SessionRenewalResult reports the outcome of an atomic renewable-session extension attempt.
type SessionRenewalResult uint8

const (
	// SessionRenewalInvalid indicates the session is missing, revoked, expired,
	// corrupted, or mismatched on immutable fields or expected deadline.
	SessionRenewalInvalid SessionRenewalResult = iota
	// SessionRenewalExtended indicates the session deadline and backend TTL were extended to newExpires.
	SessionRenewalExtended
	// SessionRenewalAlreadyExtended indicates no update was performed because either a
	// concurrent renewal already advanced the session's idle expiry while preserving
	// immutable fields, or downward timestamp truncation at stored precision left no
	// strict advance over the current deadline.
	SessionRenewalAlreadyExtended
)

// RenewableUserSessionStore is an optional extension of SessionStore[UserSessionData]
// required when WithUserSessionRenewal is enabled.
//
// All methods, including inherited Get, Consume, and Delete, must operate on the same
// underlying records, namespace, capacity limit, and serialization boundary.
// Serialization must preserve Purpose, UserID, Expires, and AbsoluteExpires without
// synthesizing missing fields. Reads and writes must detach UserID byte slices.
// Errors may be logged by callers; adapters must not include tokens, handles, or secrets.
//
// CreateRenewable must reject invalid or already-expired records, reclaim expired entries
// before enforcing capacity, return ErrSessionStoreFull when full, and persist the record
// with a unique cryptographically random token having at least 128 bits of entropy.
//
// GetRenewable returns (nil, false) for missing, expired (against either Expires or
// AbsoluteExpires), malformed, or legacy records that lack AbsoluteExpires.
//
// ExtendRenewable must execute a single atomic conditional update that serializes with
// Delete and other extensions, checking fresh server time inside the atomic operation
// (never trusting only caller time). It must:
//   - require an existing, live record with non-empty Purpose and UserID, non-zero
//     Expires and AbsoluteExpires, and Expires <= AbsoluteExpires;
//   - require expected to match the record's Purpose, UserID, and immutable AbsoluteExpires;
//   - compare timestamps by instant equality (ignoring monotonic readings and location);
//   - if the backend stores coarser precision, truncate timestamps downward (never rounding
//     upward past AbsoluteExpires) on both create and extend, return those stored values
//     from GetRenewable, and compare at stored precision (Passkey computes cookie Max-Age
//     from the requested deadline capped to whole seconds; the server remains authoritative);
//   - require expected.Session.Expires < newExpires <= AbsoluteExpires for the requested
//     deadline; if downward truncation produces no strict advance over stored Expires,
//     leave the record unchanged and return (SessionRenewalAlreadyExtended, nil);
//   - if the stored Expires equals expected.Session.Expires and truncated newExpires is
//     strictly later, update both Expires and the backend TTL without altering immutable
//     fields and return (SessionRenewalExtended, nil);
//   - if the stored Expires is strictly later than expected.Session.Expires (with matching
//     immutable fields and still live), leave the record unchanged and return
//     (SessionRenewalAlreadyExtended, nil);
//   - never upsert, recreate, shorten, consume, or overwrite newer state;
//   - return (SessionRenewalInvalid, nil) for missing, revoked, expired, rolled-back,
//     malformed, or mismatched records, and a non-nil error only for backend failures.
type RenewableUserSessionStore interface {
	SessionStore[UserSessionData]
	CreateRenewable(data RenewableUserSessionData) (string, error)
	GetRenewable(token string) (*RenewableUserSessionData, bool)
	ExtendRenewable(token string, expected RenewableUserSessionData, newExpires time.Time) (SessionRenewalResult, error)
}
