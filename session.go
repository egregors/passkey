package passkey

import (
	"bytes"
	"errors"
	"fmt"
	"math"
	"net/http"
	"time"
)

const (
	defaultSessionIdleTimeout      = 30 * time.Minute
	defaultSessionRotationInterval = 15 * time.Minute
	defaultSessionAbsoluteTimeout  = 8 * time.Hour
	defaultSessionGracePeriod      = 30 * time.Second
	userSessionPurpose             = "passkey:user-session:v2"
)

var maxUnixNanoTime = time.Unix(0, math.MaxInt64)

type policyField uint8

const (
	policyFieldIdle policyField = 1 << iota
	policyFieldRotation
	policyFieldAbsolute
	policyFieldGrace
)

// SessionPolicy configures authenticated-session lifetimes and mandatory ID rotation.
// Valid policies satisfy 0 < GracePeriod < RotationInterval < IdleTimeout < AbsoluteTimeout,
// with AbsoluteTimeout producing an expiry representable as signed Unix nanoseconds.
type SessionPolicy struct {
	IdleTimeout      time.Duration
	RotationInterval time.Duration
	AbsoluteTimeout  time.Duration
	GracePeriod      time.Duration
}

// DefaultSessionPolicy returns the default v3 authenticated-session policy.
func DefaultSessionPolicy() SessionPolicy {
	return SessionPolicy{
		IdleTimeout:      defaultSessionIdleTimeout,
		RotationInterval: defaultSessionRotationInterval,
		AbsoluteTimeout:  defaultSessionAbsoluteTimeout,
		GracePeriod:      defaultSessionGracePeriod,
	}
}

// SessionAccessMode selects whether an authentication check records session activity.
// The zero value is invalid and must be rejected.
type SessionAccessMode uint8

const (
	// SessionAccessPassive validates the session without modifying timestamps,
	// rotating the bearer token, or emitting cookies.
	SessionAccessPassive SessionAccessMode = iota + 1
	// SessionAccessActive validates the session, advances idle expiry for a live
	// current token, and rotates the bearer token when rotation is due.
	SessionAccessActive
)

// SessionAccessOutcome reports how a bearer token authenticated a logical session.
// The zero value is invalid and must be rejected.
type SessionAccessOutcome uint8

const (
	// SessionAccessCurrent indicates the current bearer token authenticated without rotating.
	SessionAccessCurrent SessionAccessOutcome = iota + 1
	// SessionAccessRotated indicates an active request with the current token rotated it to NewToken.
	SessionAccessRotated
	// SessionAccessGrace indicates the immediately preceding token authenticated within its grace window.
	SessionAccessGrace
)

// UserSessionData stores metadata for one logical authenticated session.
// Purpose, UserID, and all timestamps are required; missing v2 metadata is rejected.
type UserSessionData struct {
	Purpose           string
	UserID            []byte
	CreatedAt         time.Time
	LastActiveAt      time.Time
	IdleExpiresAt     time.Time
	RotateAt          time.Time
	AbsoluteExpiresAt time.Time
}

// SessionAccessResult describes the outcome of UserSessionStore.Access.
type SessionAccessResult struct {
	Outcome    SessionAccessOutcome
	Session    UserSessionData
	NewToken   string
	GraceUntil time.Time
}

// SessionEvaluation describes the validated transition computed by EvaluateSessionAccess.
type SessionEvaluation struct {
	Outcome    SessionAccessOutcome
	Session    UserSessionData
	GraceUntil time.Time
}

// NewUserSession creates initial authenticated-session metadata for userID at now.
func NewUserSession(userID []byte, now time.Time, policy SessionPolicy) (UserSessionData, error) {
	if len(userID) == 0 {
		return UserSessionData{}, errors.New("user ID can't be empty")
	}
	if err := validateSessionPolicy(policy, now); err != nil {
		return UserSessionData{}, err
	}
	abs := now.Add(policy.AbsoluteTimeout)
	return UserSessionData{
		Purpose:           userSessionPurpose,
		UserID:            bytes.Clone(userID),
		CreatedAt:         now,
		LastActiveAt:      now,
		IdleExpiresAt:     addCapped(now, policy.IdleTimeout, abs),
		RotateAt:          addCapped(now, policy.RotationInterval, abs),
		AbsoluteExpiresAt: abs,
	}, nil
}

// ValidateOrder verifies that all policy durations are positive and strictly ordered:
// GracePeriod < RotationInterval < IdleTimeout < AbsoluteTimeout.
// It does not check time-dependent Unix-nanosecond representability; New and NewUserSession do.
// Error messages are diagnostic only and are not part of the API contract.
func (p SessionPolicy) ValidateOrder() error {
	if p.GracePeriod <= 0 {
		return errors.New("session grace period must be positive")
	}
	if p.RotationInterval <= 0 {
		return errors.New("session rotation interval must be positive")
	}
	if p.IdleTimeout <= 0 {
		return errors.New("session idle timeout must be positive")
	}
	if p.AbsoluteTimeout <= 0 {
		return errors.New("session absolute timeout must be positive")
	}
	if p.GracePeriod >= p.RotationInterval {
		return errors.New("session grace period must be less than rotation interval")
	}
	if p.RotationInterval >= p.IdleTimeout {
		return errors.New("session rotation interval must be less than idle timeout")
	}
	if p.IdleTimeout >= p.AbsoluteTimeout {
		return errors.New("session idle timeout must be less than absolute timeout")
	}
	return nil
}

// Validate verifies that s has the expected purpose, nonempty UserID, consistent nonzero
// timestamps (including RotateAt <= IdleExpiresAt <= AbsoluteExpiresAt), and has not reached
// either expiry deadline at now. Error messages are diagnostic only and are not contractual.
func (s UserSessionData) Validate(now time.Time) error {
	if s.Purpose != userSessionPurpose {
		return errors.New("invalid session purpose")
	}
	if len(s.UserID) == 0 {
		return errors.New("empty user ID")
	}
	if s.CreatedAt.IsZero() || s.LastActiveAt.IsZero() ||
		s.IdleExpiresAt.IsZero() || s.RotateAt.IsZero() || s.AbsoluteExpiresAt.IsZero() {
		return errors.New("missing session timestamp")
	}
	if s.CreatedAt.After(s.LastActiveAt) || s.LastActiveAt.After(now) {
		return errors.New("inconsistent session activity timestamp")
	}
	if !s.LastActiveAt.Before(s.IdleExpiresAt) || s.IdleExpiresAt.After(s.AbsoluteExpiresAt) {
		return errors.New("inconsistent session expiry timestamp")
	}
	if s.RotateAt.Before(s.CreatedAt) || s.RotateAt.After(s.IdleExpiresAt) {
		return errors.New("inconsistent session rotation timestamp")
	}
	// Expiry wins at equality, even if rotation is also due.
	if !now.Before(s.IdleExpiresAt) || !now.Before(s.AbsoluteExpiresAt) {
		return errors.New("session expired")
	}
	return nil
}

// EvaluateSessionAccess validates session against now, mode, and policy and computes the
// next state for a current-token access. Adapters should obtain now and invoke this helper
// inside the atomic operation that serializes access, rotation, and revocation per logical session.
//
// If a policy change lowers IdleTimeout such that the stored RotateAt would exceed the new
// IdleExpiresAt, an active current-token access rotates immediately to keep deadlines consistent.
//
// When isCurrent is false, graceUntil is the stored grace deadline for the previous token;
// grace accesses return SessionAccessGrace without mutating Session or extending graceUntil.
// When Outcome is SessionAccessRotated, the caller must generate a unique replacement token before
// committing Session, demoting the previous current token with GraceUntil, and returning SessionAccessRotated.
func EvaluateSessionAccess(
	session UserSessionData,
	now time.Time,
	mode SessionAccessMode,
	policy SessionPolicy,
	isCurrent bool,
	graceUntil time.Time,
) (SessionEvaluation, bool) {
	if mode != SessionAccessPassive && mode != SessionAccessActive {
		return SessionEvaluation{}, false
	}
	if err := policy.ValidateOrder(); err != nil {
		return SessionEvaluation{}, false
	}
	if err := session.Validate(now); err != nil {
		return SessionEvaluation{}, false
	}

	cloned := cloneSessionData(session)
	if !isCurrent {
		maxGrace := addCapped(session.LastActiveAt, policy.GracePeriod, session.AbsoluteExpiresAt)
		if graceUntil.IsZero() || !now.Before(graceUntil) ||
			graceUntil.After(session.AbsoluteExpiresAt) || graceUntil.After(session.RotateAt) ||
			graceUntil.After(maxGrace) {
			return SessionEvaluation{}, false
		}
		return SessionEvaluation{
			Outcome:    SessionAccessGrace,
			Session:    cloned,
			GraceUntil: graceUntil,
		}, true
	}

	if mode == SessionAccessPassive {
		return SessionEvaluation{
			Outcome: SessionAccessCurrent,
			Session: cloned,
		}, true
	}

	next := cloned
	next.LastActiveAt = now
	next.IdleExpiresAt = addCapped(now, policy.IdleTimeout, session.AbsoluteExpiresAt)

	if !now.Before(session.RotateAt) || session.RotateAt.After(next.IdleExpiresAt) {
		next.RotateAt = addCapped(now, policy.RotationInterval, session.AbsoluteExpiresAt)
		return SessionEvaluation{
			Outcome:    SessionAccessRotated,
			Session:    next,
			GraceUntil: addCapped(now, policy.GracePeriod, session.AbsoluteExpiresAt),
		}, true
	}

	return SessionEvaluation{
		Outcome: SessionAccessCurrent,
		Session: next,
	}, true
}

func validateSessionPolicy(policy SessionPolicy, now time.Time) error {
	if err := policy.ValidateOrder(); err != nil {
		return err
	}
	if now.IsZero() || now.After(maxUnixNanoTime) {
		return errors.New("current time is outside representable Unix nanosecond range")
	}
	abs := now.Add(policy.AbsoluteTimeout)
	if !abs.After(now) || abs.After(maxUnixNanoTime) {
		return fmt.Errorf("session absolute timeout exceeds representable Unix nanosecond range")
	}
	return nil
}

func (p *Passkey) validateAccessResult(token string, mode SessionAccessMode, result SessionAccessResult, requestStart, now time.Time) bool {
	if mode != SessionAccessPassive && mode != SessionAccessActive {
		return false
	}
	if err := result.Session.Validate(now); err != nil {
		return false
	}
	s := result.Session
	switch result.Outcome {
	case SessionAccessCurrent:
		if result.NewToken != "" || !result.GraceUntil.IsZero() {
			return false
		}
		// Reject active-current results that were already due at requestStart (or after LastActiveAt)
		// without falsely rejecting a legitimate deadline crossing after lock release.
		if mode == SessionAccessActive {
			if !s.LastActiveAt.Before(s.RotateAt) || !s.RotateAt.After(requestStart) {
				return false
			}
		}
		return true
	case SessionAccessRotated:
		if mode != SessionAccessActive {
			return false
		}
		if !isValidSessionToken(p.cookieSettings.userSessionName, result.NewToken) || result.NewToken == token {
			return false
		}
		maxGrace := addCapped(s.LastActiveAt, p.sessionPolicy.GracePeriod, s.AbsoluteExpiresAt)
		maxRotate := addCapped(s.LastActiveAt, p.sessionPolicy.RotationInterval, s.AbsoluteExpiresAt)
		return !result.GraceUntil.IsZero() &&
			result.GraceUntil.After(s.LastActiveAt) &&
			!result.GraceUntil.After(s.RotateAt) &&
			!result.GraceUntil.After(maxGrace) &&
			!s.RotateAt.After(maxRotate)
	case SessionAccessGrace:
		if result.NewToken != "" {
			return false
		}
		maxGrace := addCapped(s.LastActiveAt, p.sessionPolicy.GracePeriod, s.AbsoluteExpiresAt)
		return !result.GraceUntil.IsZero() &&
			now.Before(result.GraceUntil) &&
			!result.GraceUntil.After(s.AbsoluteExpiresAt) &&
			!result.GraceUntil.After(s.RotateAt) &&
			!result.GraceUntil.After(maxGrace)
	default:
		return false
	}
}

func addCapped(base time.Time, d time.Duration, limit time.Time) time.Time {
	if !base.Before(limit) {
		return limit
	}
	next := base.Add(d)
	if next.Before(base) || next.After(limit) {
		return limit
	}
	return next
}

func cloneSessionData(s UserSessionData) UserSessionData {
	s.UserID = bytes.Clone(s.UserID)
	return s
}

func isValidSessionToken(cookieName, token string) bool {
	if token == "" {
		return false
	}
	// RFC 6265 cookie-octet validation: net/http.Cookie.Valid does not reject
	// invalid value bytes (such as spaces, quotes, commas, semicolons, or backslashes).
	for i := range len(token) {
		b := token[i]
		if b < 0x21 || b > 0x7e || b == '"' || b == ',' || b == ';' || b == '\\' {
			return false
		}
	}
	//nolint:gosec // Validation only; this cookie is never sent.
	return (&http.Cookie{Name: cookieName, Value: token}).Valid() == nil
}
