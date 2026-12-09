package auth

import (
	"context"
	"errors"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/BlackWebWolf/yardlock/internal/core"
)

// Audit actions of group assignments.
const (
	AuditGroupAssign = "user.group_assign"
	AuditGroupRemove = "user.group_remove"
)

// UserSeen is what a sign-in or group re-check learned about a user.
type UserSeen struct {
	Provider, Subject, Email, Display string
	EmailVerified                     bool
	IdPGroups, StaticGroups           []string
	At                                time.Time
}

// GroupAssignment grants Group to the user with (Provider, Email), signed in or not yet.
type GroupAssignment struct {
	Provider, Email, Group string
	By, Reason             string
	At                     time.Time
}

// DirectoryUser is a known identity or a pending (pre-assigned) email; Subject is empty when pending.
type DirectoryUser struct {
	Provider, Subject, Email, Display string
	EmailVerified                     bool
	IdPGroups, StaticGroups           []string
	LastSeen                          *time.Time
	Assignments                       []GroupAssignment
}

var ErrAssignmentNotFound = errors.New("auth: group assignment not found")

// Directory stores users seen at sign-in and admin group assignments. Assign and Unassign audit in the
// same transaction; Unassign also drops the group from the user's live sessions and forces their re-check.
type Directory interface {
	// Seen records u and returns the groups assigned to (provider, email); none unless the email is verified.
	Seen(ctx context.Context, u UserSeen) ([]string, error)
	Users(ctx context.Context, query string, limit int) ([]DirectoryUser, error)
	// Identity returns the provider and email of a signed-in subject.
	Identity(ctx context.Context, subject string) (provider, email string, ok bool, err error)
	Assign(ctx context.Context, a GroupAssignment) (bool, error)
	Unassign(ctx context.Context, a GroupAssignment) error
	Events(ctx context.Context, provider, email string, limit int) ([]core.AuditEvent, error)
}

// UserAuditSubject is the audit subject of a user's group changes.
func UserAuditSubject(provider, email string) string { return "user:" + provider + ":" + email }

func NormalizeEmail(e string) string { return strings.ToLower(strings.TrimSpace(e)) }

// MemoryDirectory is an in-process Directory for tests.
type MemoryDirectory struct {
	Sessions *MemorySessionStore
	Now      func() time.Time

	mu       sync.Mutex
	seen     map[[2]string]UserSeen
	assigned []GroupAssignment
	events   []core.AuditEvent
}

var _ Directory = (*MemoryDirectory)(nil)

func NewMemoryDirectory(sessions *MemorySessionStore) *MemoryDirectory {
	return &MemoryDirectory{Sessions: sessions, Now: time.Now, seen: map[[2]string]UserSeen{}}
}

func (d *MemoryDirectory) assignedTo(provider, email string) []GroupAssignment {
	var out []GroupAssignment
	for _, a := range d.assigned {
		if a.Provider == provider && a.Email == email {
			out = append(out, a)
		}
	}
	return out
}

func (d *MemoryDirectory) Seen(_ context.Context, u UserSeen) ([]string, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	u.Email = NormalizeEmail(u.Email)
	d.seen[[2]string{u.Provider, u.Subject}] = u
	if !u.EmailVerified || u.Email == "" {
		return nil, nil
	}
	var out []string
	for _, a := range d.assignedTo(u.Provider, u.Email) {
		out = append(out, a.Group)
	}
	slices.Sort(out)
	return out, nil
}

func (d *MemoryDirectory) Users(_ context.Context, query string, limit int) ([]DirectoryUser, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	query = strings.ToLower(query)
	var out []DirectoryUser
	known := map[[2]string]bool{}
	for _, u := range d.seen {
		at := u.At
		du := DirectoryUser{
			Provider: u.Provider, Subject: u.Subject, Email: u.Email, Display: u.Display, EmailVerified: u.EmailVerified,
			IdPGroups: u.IdPGroups, StaticGroups: u.StaticGroups, LastSeen: &at,
		}
		if u.EmailVerified {
			du.Assignments = d.assignedTo(u.Provider, u.Email)
			known[[2]string{u.Provider, u.Email}] = true
		}
		out = append(out, du)
	}
	for _, a := range d.assigned {
		k := [2]string{a.Provider, a.Email}
		if !known[k] {
			known[k] = true
			out = append(out, DirectoryUser{Provider: a.Provider, Email: a.Email, Assignments: d.assignedTo(a.Provider, a.Email)})
		}
	}
	out = slices.DeleteFunc(out, func(u DirectoryUser) bool {
		return query != "" && !strings.Contains(strings.ToLower(u.Email+" "+u.Display), query)
	})
	slices.SortFunc(out, func(a, b DirectoryUser) int {
		return strings.Compare(a.Email+"\x00"+a.Provider+"\x00"+a.Subject, b.Email+"\x00"+b.Provider+"\x00"+b.Subject)
	})
	if len(out) > limit {
		out = out[:limit]
	}
	return out, nil
}

func (d *MemoryDirectory) Identity(_ context.Context, subject string) (string, string, bool, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	for k, u := range d.seen {
		if k[1] == subject {
			return u.Provider, u.Email, true, nil
		}
	}
	return "", "", false, nil
}

func (d *MemoryDirectory) Assign(_ context.Context, a GroupAssignment) (bool, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if slices.ContainsFunc(d.assignedTo(a.Provider, a.Email), func(x GroupAssignment) bool { return x.Group == a.Group }) {
		return false, nil
	}
	d.assigned = append(d.assigned, a)
	d.audit(AuditGroupAssign, a, 0)
	return true, nil
}

func (d *MemoryDirectory) Unassign(_ context.Context, a GroupAssignment) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	i := slices.IndexFunc(d.assigned, func(x GroupAssignment) bool {
		return x.Provider == a.Provider && x.Email == a.Email && x.Group == a.Group
	})
	if i < 0 {
		return ErrAssignmentNotFound
	}
	d.assigned = slices.Delete(d.assigned, i, i+1)
	var subjects []string
	for k, u := range d.seen {
		if k[0] == a.Provider && u.Email == a.Email {
			subjects = append(subjects, k[1])
		}
	}
	n := 0
	if d.Sessions != nil {
		n = d.Sessions.DropGroup(a.Provider, subjects, a.Group)
	}
	d.audit(AuditGroupRemove, a, n)
	return nil
}

func (d *MemoryDirectory) audit(action string, a GroupAssignment, sessions int) {
	d.events = append(d.events, core.AuditEvent{
		Seq: int64(len(d.events) + 1), At: a.At, Actor: a.By, Action: action, Subject: UserAuditSubject(a.Provider, a.Email),
		Data: map[string]any{"provider": a.Provider, "email": a.Email, "group": a.Group, "reason": a.Reason, "sessions": sessions},
	})
}

func (d *MemoryDirectory) Events(_ context.Context, provider, email string, limit int) ([]core.AuditEvent, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	var out []core.AuditEvent
	for i := len(d.events) - 1; i >= 0 && len(out) < limit; i-- {
		if d.events[i].Subject == UserAuditSubject(provider, email) {
			out = append(out, d.events[i])
		}
	}
	return out, nil
}
