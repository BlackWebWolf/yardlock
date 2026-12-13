package auth

import (
	"context"
	"errors"
	"slices"
	"sync"
	"time"
)

// Audit actions of the session lifecycle.
const (
	AuditSessionLogin     = "session.login"
	AuditSessionLogout    = "session.logout"
	AuditSessionRevokeAll = "session.revoke_all"
	AuditSessionAdmin     = "session.admin_revoke"
	AuditSessionIdPEnd    = "session.idp_refused"
)

var ErrSessionNotFound = errors.New("auth: session not found")

// SessionRecord is one server-side session. IDHash is SHA-256 of the id the cookie carries.
type SessionRecord struct {
	IDHash                                                              []byte
	Provider, Subject, Display, UserAgent                               string
	Groups                                                              []string
	RefreshEnc                                                          []byte
	CreatedAt, LastSeenAt, ExpiresAt, GroupsCheckedAt, GroupsVerifiedAt time.Time
	RevokedAt                                                           *time.Time
}

// SessionEvent describes why sessions end; stores append it to the audit log in the same transaction.
type SessionEvent struct {
	Action, Actor, Reason string
	At                    time.Time
}

// SessionStore persists sessions. Implementations audit Create (AuditSessionLogin) and every revocation.
type SessionStore interface {
	Create(ctx context.Context, r SessionRecord) error
	Get(ctx context.Context, idHash []byte) (SessionRecord, error)
	Touch(ctx context.Context, idHash []byte, at time.Time) error
	// ClaimRecheck moves groups_checked_at from old to at; only one concurrent caller wins.
	ClaimRecheck(ctx context.Context, idHash []byte, old, at time.Time) (bool, error)
	// SetGroups stores the next refresh token and, unless groups_checked_at moved away from at since the
	// claim (a forced re-check after a group removal), the groups.
	SetGroups(ctx context.Context, idHash []byte, groups []string, refreshEnc []byte, at time.Time) error
	Revoke(ctx context.Context, idHash []byte, ev SessionEvent) (bool, error)
	// RevokeSubject ends every live session of subject and audits the action even when none were live.
	RevokeSubject(ctx context.Context, subject string, ev SessionEvent) (int, error)
	ListActive(ctx context.Context, subject string, now time.Time, idle time.Duration) ([]SessionRecord, error)
	DeleteExpired(ctx context.Context, now time.Time, idle time.Duration) (int64, error)
}

// MemorySessionStore is an in-process SessionStore for tests; it records the events it would audit.
type MemorySessionStore struct {
	mu     sync.Mutex
	rows   map[string]SessionRecord
	Events []SessionEvent
}

var _ SessionStore = (*MemorySessionStore)(nil)

func NewMemorySessionStore() *MemorySessionStore {
	return &MemorySessionStore{rows: map[string]SessionRecord{}}
}

func (s *MemorySessionStore) Create(_ context.Context, r SessionRecord) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.rows[string(r.IDHash)] = r
	s.Events = append(s.Events, SessionEvent{Action: AuditSessionLogin, Actor: r.Subject, At: r.CreatedAt})
	return nil
}

func (s *MemorySessionStore) Get(_ context.Context, h []byte) (SessionRecord, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	r, ok := s.rows[string(h)]
	if !ok {
		return SessionRecord{}, ErrSessionNotFound
	}
	r.Groups = slices.Clone(r.Groups)
	return r, nil
}

func (s *MemorySessionStore) update(h []byte, f func(*SessionRecord)) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if r, ok := s.rows[string(h)]; ok && r.RevokedAt == nil {
		f(&r)
		s.rows[string(h)] = r
	}
}

func (s *MemorySessionStore) Touch(_ context.Context, h []byte, at time.Time) error {
	s.update(h, func(r *SessionRecord) { r.LastSeenAt = at })
	return nil
}

func (s *MemorySessionStore) ClaimRecheck(_ context.Context, h []byte, old, at time.Time) (bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	r, ok := s.rows[string(h)]
	if !ok || r.RevokedAt != nil || !r.GroupsCheckedAt.Equal(old) {
		return false, nil
	}
	r.GroupsCheckedAt = at
	s.rows[string(h)] = r
	return true, nil
}

func (s *MemorySessionStore) SetGroups(_ context.Context, h []byte, groups []string, enc []byte, at time.Time) error {
	s.update(h, func(r *SessionRecord) {
		r.RefreshEnc = enc
		if r.GroupsCheckedAt.Equal(at) {
			r.Groups, r.GroupsVerifiedAt = slices.Clone(groups), at
		}
	})
	return nil
}

// DropGroup removes group from the live sessions of subjects signed in through provider and forces
// their re-check on the next request.
func (s *MemorySessionStore) DropGroup(provider string, subjects []string, group string) int {
	s.mu.Lock()
	defer s.mu.Unlock()
	n := 0
	for k, r := range s.rows {
		if r.RevokedAt == nil && r.Provider == provider && slices.Contains(subjects, r.Subject) {
			r.Groups = slices.DeleteFunc(slices.Clone(r.Groups), func(g string) bool { return g == group })
			r.GroupsCheckedAt = time.Time{}
			s.rows[k] = r
			n++
		}
	}
	return n
}

func (s *MemorySessionStore) Revoke(_ context.Context, h []byte, ev SessionEvent) (bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	r, ok := s.rows[string(h)]
	if !ok || r.RevokedAt != nil {
		return false, nil
	}
	r.RevokedAt = &ev.At
	s.rows[string(h)] = r
	s.Events = append(s.Events, ev)
	return true, nil
}

func (s *MemorySessionStore) RevokeSubject(_ context.Context, subject string, ev SessionEvent) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	n := 0
	for k, r := range s.rows {
		if r.Subject == subject && r.RevokedAt == nil && ev.At.Before(r.ExpiresAt) {
			at := ev.At
			r.RevokedAt = &at
			s.rows[k] = r
			n++
		}
	}
	s.Events = append(s.Events, ev)
	return n, nil
}

func (s *MemorySessionStore) ListActive(_ context.Context, subject string, now time.Time, idle time.Duration) ([]SessionRecord, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []SessionRecord
	for _, r := range s.rows {
		if r.Subject == subject && r.RevokedAt == nil && now.Before(r.ExpiresAt) && now.Sub(r.LastSeenAt) < idle {
			out = append(out, r)
		}
	}
	slices.SortFunc(out, func(a, b SessionRecord) int { return b.CreatedAt.Compare(a.CreatedAt) })
	return out, nil
}

func (s *MemorySessionStore) DeleteExpired(_ context.Context, now time.Time, idle time.Duration) (int64, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	var n int64
	for k, r := range s.rows {
		if r.RevokedAt != nil || !now.Before(r.ExpiresAt) || now.Sub(r.LastSeenAt) >= idle {
			delete(s.rows, k)
			n++
		}
	}
	return n, nil
}

// Raw returns the stored rows, e.g. to assert that nothing in them equals a cookie value.
func (s *MemorySessionStore) Raw() []SessionRecord {
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []SessionRecord
	for _, r := range s.rows {
		out = append(out, r)
	}
	return out
}
