package passkey

import (
	"bytes"
	"errors"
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

// SessionPolicy configures authenticated-session lifetimes and mandatory ID rotation.
// Valid policies satisfy 0 < GracePeriod < RotationInterval < IdleTimeout < AbsoluteTimeout,
// with AbsoluteTimeout yielding an expiry representable as signed Unix nanoseconds.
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

// ValidateOrder checks that all policy durations are positive and strictly ordered.
// Time-dependent Unix-nanosecond representability is checked by New and NewUserSession.
func (p SessionPolicy) ValidateOrder() error {
	if p.GracePeriod <= 0 || p.GracePeriod >= p.RotationInterval ||
		p.RotationInterval >= p.IdleTimeout || p.IdleTimeout >= p.AbsoluteTimeout {
		return errors.New("invalid session policy: require 0 < grace < rotation < idle < absolute")
	}
	return nil
}

// SessionAccessMode selects whether an authentication check records activity. Zero is invalid.
type SessionAccessMode uint8

const (
	SessionAccessPassive SessionAccessMode = iota + 1
	SessionAccessActive
)

// SessionAccessOutcome reports how a bearer token authenticated a logical session. Zero is invalid.
type SessionAccessOutcome uint8

const (
	SessionAccessCurrent SessionAccessOutcome = iota + 1
	SessionAccessRotated
	SessionAccessGrace
)

// UserSessionData stores metadata for one logical authenticated session.
type UserSessionData struct {
	Purpose           string
	UserID            []byte
	CreatedAt         time.Time
	LastActiveAt      time.Time
	IdleExpiresAt     time.Time
	RotateAt          time.Time
	AbsoluteExpiresAt time.Time
}

// Validate checks purpose, nonempty UserID, nonzero consistent timestamps
// (including RotateAt <= IdleExpiresAt <= AbsoluteExpiresAt), and liveness at now.
// Error messages are diagnostic only and are not part of the API contract.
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
	// RotateAt <= IdleExpiresAt <= AbsoluteExpiresAt, so idle expiry covers both caps at equality.
	if !now.Before(s.IdleExpiresAt) {
		return errors.New("session expired")
	}
	return nil
}

// SessionAccessResult describes the outcome of UserSessionStore.Access or EvaluateSessionAccess.
// EvaluateSessionAccess leaves NewToken empty even on SessionAccessRotated; adapters must populate
// NewToken with a unique replacement bearer token before committing the transition.
type SessionAccessResult struct {
	Outcome    SessionAccessOutcome
	Session    UserSessionData
	NewToken   string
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
	return UserSessionData{
		Purpose:           userSessionPurpose,
		UserID:            bytes.Clone(userID),
		CreatedAt:         now,
		LastActiveAt:      now,
		IdleExpiresAt:     now.Add(policy.IdleTimeout),
		RotateAt:          now.Add(policy.RotationInterval),
		AbsoluteExpiresAt: now.Add(policy.AbsoluteTimeout),
	}, nil
}

// EvaluateSessionAccess validates session against now, mode, and policy and computes the
// transition for the adapter to commit atomically. Lowering IdleTimeout across a restart can
// trigger early rotation on active current-token access when RotateAt exceeds the new IdleExpiresAt.
// For grace accesses (isCurrent == false), callers must not mutate session or extend graceUntil.
func EvaluateSessionAccess(
	session UserSessionData,
	now time.Time,
	mode SessionAccessMode,
	policy SessionPolicy,
	isCurrent bool,
	graceUntil time.Time,
) (SessionAccessResult, bool) {
	if (mode != SessionAccessPassive && mode != SessionAccessActive) ||
		policy.ValidateOrder() != nil || session.Validate(now) != nil {
		return SessionAccessResult{}, false
	}

	res := SessionAccessResult{
		Outcome: SessionAccessCurrent,
		Session: cloneSessionData(session),
	}
	if !isCurrent {
		if !now.Before(graceUntil) || !validGraceUntil(session, graceUntil, policy) {
			return SessionAccessResult{}, false
		}
		res.Outcome = SessionAccessGrace
		res.GraceUntil = graceUntil
		return res, true
	}
	if mode == SessionAccessPassive {
		return res, true
	}

	res.Session.LastActiveAt = now
	res.Session.IdleExpiresAt = addCapped(now, policy.IdleTimeout, session.AbsoluteExpiresAt)
	if !now.Before(session.RotateAt) || session.RotateAt.After(res.Session.IdleExpiresAt) {
		res.Outcome = SessionAccessRotated
		res.Session.RotateAt = addCapped(now, policy.RotationInterval, session.AbsoluteExpiresAt)
		res.GraceUntil = addCapped(now, policy.GracePeriod, session.AbsoluteExpiresAt)
	}
	return res, true
}

func validateSessionPolicy(policy SessionPolicy, now time.Time) error {
	if err := policy.ValidateOrder(); err != nil {
		return err
	}
	if now.IsZero() || now.After(maxUnixNanoTime) {
		return errors.New("current time is outside representable Unix nanosecond range")
	}
	if abs := now.Add(policy.AbsoluteTimeout); !abs.After(now) || abs.After(maxUnixNanoTime) {
		return errors.New("session absolute timeout exceeds representable Unix nanosecond range")
	}
	return nil
}

func (p *Passkey) validateAccessResult(token string, mode SessionAccessMode, result SessionAccessResult, requestStart, now time.Time) bool {
	if (mode != SessionAccessPassive && mode != SessionAccessActive) || result.Session.Validate(now) != nil {
		return false
	}
	s := result.Session
	switch result.Outcome {
	case SessionAccessCurrent:
		if result.NewToken != "" || !result.GraceUntil.IsZero() {
			return false
		}
		// Check both LastActiveAt and requestStart so overdue results fail without rejecting
		// a legitimate deadline crossing after the store releases its lock.
		return mode != SessionAccessActive || (s.LastActiveAt.Before(s.RotateAt) && s.RotateAt.After(requestStart))
	case SessionAccessRotated:
		maxRotate := addCapped(s.LastActiveAt, p.sessionPolicy.RotationInterval, s.AbsoluteExpiresAt)
		return mode == SessionAccessActive &&
			isValidSessionToken(p.cookieSettings.userSessionName, result.NewToken) &&
			result.NewToken != token &&
			result.GraceUntil.After(s.LastActiveAt) &&
			validGraceUntil(s, result.GraceUntil, p.sessionPolicy) &&
			!s.RotateAt.After(maxRotate)
	case SessionAccessGrace:
		return result.NewToken == "" &&
			now.Before(result.GraceUntil) &&
			validGraceUntil(s, result.GraceUntil, p.sessionPolicy)
	default:
		return false
	}
}

func validGraceUntil(s UserSessionData, graceUntil time.Time, policy SessionPolicy) bool {
	return !graceUntil.IsZero() &&
		!graceUntil.After(s.RotateAt) &&
		!graceUntil.After(addCapped(s.LastActiveAt, policy.GracePeriod, s.AbsoluteExpiresAt))
}

func addCapped(base time.Time, d time.Duration, limit time.Time) time.Time {
	if !base.Before(limit) {
		return limit
	}
	if next := base.Add(d); !next.Before(base) && !next.After(limit) {
		return next
	}
	return limit
}

func cloneSessionData(s UserSessionData) UserSessionData {
	s.UserID = bytes.Clone(s.UserID)
	return s
}

func isValidSessionToken(cookieName, token string) bool {
	if token == "" {
		return false
	}
	// net/http.Cookie.Valid does not reject invalid RFC 6265 value bytes.
	for i := range len(token) {
		b := token[i]
		if b < 0x21 || b > 0x7e || b == '"' || b == ',' || b == ';' || b == '\\' {
			return false
		}
	}
	//nolint:gosec // Validation only; this cookie is never sent.
	return (&http.Cookie{Name: cookieName, Value: token}).Valid() == nil
}
