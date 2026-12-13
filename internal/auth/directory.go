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

// Audit actions of group assignments and access requests.
const (
	AuditGroupAssign   = "user.group_assign"
	AuditGroupRemove   = "user.group_remove"
	AuditAdminGranted  = "admin.granted"
	AuditAdminRevoked  = "admin.revoked"
	AuditAccessDismiss = "user.access_dismiss"
)

// DefaultMaxAccessRequests caps the access requests kept; beyond it dismissed, then oldest entries go.
const DefaultMaxAccessRequests = 500

// UserSeen is what a sign-in or group re-check learned about a user.
type UserSeen struct {
	Provider, Subject, Email, Display string
	EmailVerified                     bool
	IdPGroups, StaticGroups           []string
	At                                time.Time
}

// GroupAssignment grants Group to the identity (Provider, Subject). With Subject empty it is a pre-assignment
// of a verified Email that binds to the first identity signing in with that email.
type GroupAssignment struct {
	Provider, Subject, Email, Group string
	By, Reason                      string
	At                              time.Time
}

// AccessRequest is a sign-in that ended without any group. Email is set only when verified.
type AccessRequest struct {
	Provider, Subject, Email, Display string
	FirstAt, LastAt                   time.Time
	Attempts                          int
}

// DirectoryUser is a known identity, an identity granted groups that has not signed in since (LastSeen nil),
// or an unbound pre-assignment (Subject empty).
type DirectoryUser struct {
	Provider, Subject, Email, Display string
	EmailVerified                     bool
	IdPGroups, StaticGroups           []string
	LastSeen                          *time.Time
	Assignments                       []GroupAssignment
}

// GroupChange adds and removes assigned groups of one identity (or email pre-assignment) in one transaction,
// with one audit event per group that actually changed.
type GroupChange struct {
	Provider, Subject, Email string
	Add, Remove              []string
	By, Reason               string
	At                       time.Time
	// AccessRequest closes the open access request of Subject first (ErrAccessRequestNotFound without one).
	AccessRequest bool
	// AdminGroups audit as admin.granted/admin.revoked. Removing one fails with ErrLastAdmin when afterwards no
	// identity of AdminProviders holds an admin group from any source (IdP, static or assigned).
	AdminGroups, AdminProviders []string
}

type GroupChangeResult struct {
	Added, Removed []string
	// Sessions is the number of live sessions that lost a removed group.
	Sessions int64
}

var (
	ErrAssignmentNotFound    = errors.New("auth: group assignment not found")
	ErrAccessRequestNotFound = errors.New("auth: access request not found")
	ErrLastAdmin             = errors.New("auth: the last admin cannot be removed")
)

// Directory stores users seen at sign-in, admin group assignments and access requests. ChangeGroups and
// DismissAccess audit in the same transaction; a removal also drops the group from the user's live sessions
// and forces their re-check.
type Directory interface {
	// Assigned returns the groups bound to (provider, subject) when subject is set and, for a verified email,
	// its unbound pre-assignments. It writes nothing.
	Assigned(ctx context.Context, provider, subject, email string, verified bool) ([]string, error)
	// Seen records u, binds the unbound pre-assignments of its verified email to u.Subject and drops its
	// access request.
	Seen(ctx context.Context, u UserSeen) error
	Users(ctx context.Context, query string, limit int) ([]DirectoryUser, error)
	// Identity returns the provider and email of a subject that signed in or holds a bound assignment.
	Identity(ctx context.Context, subject string) (provider, email string, ok bool, err error)
	// Subjects lists the identities of provider whose verified email is email.
	Subjects(ctx context.Context, provider, email string) ([]string, error)
	ChangeGroups(ctx context.Context, c GroupChange) (GroupChangeResult, error)
	// Events returns the audit events of the user's email and, when given, subject; newest first.
	Events(ctx context.Context, provider, email, subject string, limit int) ([]core.AuditEvent, error)
	// RequestAccess records or bumps an access request, keeping at most max entries.
	RequestAccess(ctx context.Context, r AccessRequest, max int) error
	// AccessRequests lists undismissed requests, latest attempt first.
	AccessRequests(ctx context.Context, limit int) ([]AccessRequest, error)
	DismissAccess(ctx context.Context, provider, subject, by, reason string, at time.Time) error
}

// UserAuditSubject is the audit subject of a user's group changes: the identity once bound, else the email.
func UserAuditSubject(provider, subject, email string) string {
	if subject != "" {
		return "user:" + subject
	}
	return "user:" + provider + ":" + email
}

func NormalizeEmail(e string) string { return strings.ToLower(strings.TrimSpace(e)) }

// ChangeAudit is the action and data of the audit event for one group of c.
func ChangeAudit(c GroupChange, group string, added bool, sessions int64) (string, map[string]any) {
	d := map[string]any{"provider": c.Provider, "email": c.Email, "group": group, "reason": c.Reason}
	if c.Subject != "" {
		d["subject"] = c.Subject
	}
	if !added {
		d["sessions"] = sessions
	}
	if c.AccessRequest {
		d["access_request"] = true
	}
	admin := slices.Contains(c.AdminGroups, group)
	switch {
	case added && admin:
		return AuditAdminGranted, d
	case added:
		return AuditGroupAssign, d
	case admin:
		return AuditAdminRevoked, d
	}
	return AuditGroupRemove, d
}

// MemoryDirectory is an in-process Directory for tests.
type MemoryDirectory struct {
	Sessions *MemorySessionStore
	Now      func() time.Time

	mu       sync.Mutex
	seen     map[[2]string]UserSeen
	assigned []GroupAssignment
	requests map[[2]string]*memRequest
	events   []core.AuditEvent
}

type memRequest struct {
	AccessRequest
	dismissed bool
}

var _ Directory = (*MemoryDirectory)(nil)

func NewMemoryDirectory(sessions *MemorySessionStore) *MemoryDirectory {
	return &MemoryDirectory{Sessions: sessions, Now: time.Now, seen: map[[2]string]UserSeen{}, requests: map[[2]string]*memRequest{}}
}

func (a GroupAssignment) same(b GroupAssignment) bool {
	if a.Provider != b.Provider || a.Subject != b.Subject || a.Group != b.Group {
		return false
	}
	return a.Subject != "" || a.Email == b.Email
}

func (d *MemoryDirectory) Assigned(_ context.Context, provider, subject, email string, verified bool) ([]string, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	email = NormalizeEmail(email)
	var out []string
	for _, a := range d.assigned {
		if a.Provider == provider && ((subject != "" && a.Subject == subject) || (a.Subject == "" && verified && email != "" && a.Email == email)) {
			out = union(out, []string{a.Group})
		}
	}
	slices.Sort(out)
	return out, nil
}

func (d *MemoryDirectory) Seen(_ context.Context, u UserSeen) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	u.Email = NormalizeEmail(u.Email)
	d.seen[[2]string{u.Provider, u.Subject}] = u
	delete(d.requests, [2]string{u.Provider, u.Subject})
	if !u.EmailVerified || u.Email == "" {
		return nil
	}
	var keep []GroupAssignment
	for _, a := range d.assigned {
		if a.Provider == u.Provider && a.Subject == "" && a.Email == u.Email {
			a.Subject = u.Subject
			if slices.ContainsFunc(keep, a.same) || slices.ContainsFunc(d.assigned, a.same) {
				continue
			}
		}
		keep = append(keep, a)
	}
	d.assigned = keep
	return nil
}

func (d *MemoryDirectory) Users(_ context.Context, query string, limit int) ([]DirectoryUser, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	query = strings.ToLower(query)
	var out []DirectoryUser
	for _, u := range d.seen {
		at := u.At
		out = append(out, DirectoryUser{
			Provider: u.Provider, Subject: u.Subject, Email: u.Email, Display: u.Display, EmailVerified: u.EmailVerified,
			IdPGroups: u.IdPGroups, StaticGroups: u.StaticGroups, LastSeen: &at,
		})
	}
	match := func(u DirectoryUser, a GroupAssignment) bool {
		return u.Provider == a.Provider && u.Subject == a.Subject && (a.Subject != "" || u.Email == a.Email)
	}
	for _, a := range d.assigned {
		if !slices.ContainsFunc(out, func(u DirectoryUser) bool { return match(u, a) }) {
			out = append(out, DirectoryUser{Provider: a.Provider, Subject: a.Subject, Email: a.Email})
		}
	}
	for i, u := range out {
		for _, a := range d.assigned {
			if match(u, a) {
				out[i].Assignments = append(out[i].Assignments, a)
			}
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
	for _, a := range d.assigned {
		if a.Subject != "" && a.Subject == subject {
			return a.Provider, a.Email, true, nil
		}
	}
	return "", "", false, nil
}

func (d *MemoryDirectory) Subjects(_ context.Context, provider, email string) ([]string, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	var out []string
	for k, u := range d.seen {
		if k[0] == provider && u.EmailVerified && u.Email == email {
			out = append(out, k[1])
		}
	}
	slices.Sort(out)
	return out, nil
}

func (d *MemoryDirectory) ChangeGroups(_ context.Context, c GroupChange) (GroupChangeResult, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	var res GroupChangeResult
	if c.AccessRequest {
		k := [2]string{c.Provider, c.Subject}
		r, ok := d.requests[k]
		if !ok || r.dismissed || c.Subject == "" {
			return res, ErrAccessRequestNotFound
		}
		c.Email = r.Email
		delete(d.requests, k)
	}
	next := slices.Clone(d.assigned)
	at := GroupAssignment{Provider: c.Provider, Subject: c.Subject, Email: c.Email, By: c.By, Reason: c.Reason, At: c.At}
	var added, removed []string
	for _, g := range c.Add {
		a := at
		a.Group = g
		if !slices.ContainsFunc(next, a.same) && !slices.Contains(added, g) {
			next = append(next, a)
			added = append(added, g)
		}
	}
	for _, g := range c.Remove {
		a := at
		a.Group = g
		if i := slices.IndexFunc(next, a.same); i >= 0 && !slices.Contains(added, g) {
			if c.Email == "" {
				c.Email = next[i].Email
			}
			next = slices.Delete(next, i, i+1)
			removed = append(removed, g)
		}
	}
	if slices.ContainsFunc(removed, func(g string) bool { return slices.Contains(c.AdminGroups, g) }) && d.admins(next, c) == 0 {
		return res, ErrLastAdmin
	}
	d.assigned = next
	for _, g := range removed {
		if d.Sessions != nil && c.Subject != "" {
			res.Sessions = max(res.Sessions, int64(d.Sessions.DropGroup(c.Provider, []string{c.Subject}, g)))
		}
	}
	for _, g := range added {
		action, data := ChangeAudit(c, g, true, 0)
		d.audit(action, UserAuditSubject(c.Provider, c.Subject, c.Email), c.By, c.At, data)
	}
	for _, g := range removed {
		action, data := ChangeAudit(c, g, false, res.Sessions)
		d.audit(action, UserAuditSubject(c.Provider, c.Subject, c.Email), c.By, c.At, data)
	}
	res.Added, res.Removed = added, removed
	return res, nil
}

// admins counts the identities of c.AdminProviders holding an admin group from any source, given assigned.
func (d *MemoryDirectory) admins(assigned []GroupAssignment, c GroupChange) int {
	who := map[[2]string]bool{}
	isAdmin := func(g string) bool { return slices.Contains(c.AdminGroups, g) }
	for k, u := range d.seen {
		if slices.Contains(c.AdminProviders, u.Provider) && (slices.ContainsFunc(u.IdPGroups, isAdmin) || slices.ContainsFunc(u.StaticGroups, isAdmin)) {
			who[k] = true
		}
	}
	for _, a := range assigned {
		if a.Subject != "" && slices.Contains(c.AdminProviders, a.Provider) && isAdmin(a.Group) {
			who[[2]string{a.Provider, a.Subject}] = true
		}
	}
	return len(who)
}

func (d *MemoryDirectory) audit(action, subject, actor string, at time.Time, data map[string]any) {
	d.events = append(d.events, core.AuditEvent{Seq: int64(len(d.events) + 1), At: at, Actor: actor, Action: action, Subject: subject, Data: data})
}

func (d *MemoryDirectory) Events(_ context.Context, provider, email, subject string, limit int) ([]core.AuditEvent, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	keys := []string{UserAuditSubject(provider, "", email)}
	if subject != "" {
		keys = append(keys, UserAuditSubject(provider, subject, email))
	}
	var out []core.AuditEvent
	for i := len(d.events) - 1; i >= 0 && len(out) < limit; i-- {
		if slices.Contains(keys, d.events[i].Subject) {
			out = append(out, d.events[i])
		}
	}
	return out, nil
}

func (d *MemoryDirectory) RequestAccess(_ context.Context, r AccessRequest, max int) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	k := [2]string{r.Provider, r.Subject}
	if cur, ok := d.requests[k]; ok {
		cur.Email, cur.Display, cur.LastAt, cur.Attempts = r.Email, r.Display, r.LastAt, cur.Attempts+1
		return nil
	}
	r.FirstAt, r.Attempts = r.LastAt, 1
	d.requests[k] = &memRequest{AccessRequest: r}
	for len(d.requests) > max {
		var victim [2]string
		var best *memRequest
		for kk, v := range d.requests {
			if kk == k {
				continue
			}
			if best == nil || (v.dismissed && !best.dismissed) || (v.dismissed == best.dismissed && v.LastAt.Before(best.LastAt)) {
				victim, best = kk, v
			}
		}
		if best == nil {
			break
		}
		delete(d.requests, victim)
	}
	return nil
}

func (d *MemoryDirectory) AccessRequests(_ context.Context, limit int) ([]AccessRequest, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	var out []AccessRequest
	for _, r := range d.requests {
		if !r.dismissed {
			out = append(out, r.AccessRequest)
		}
	}
	slices.SortFunc(out, func(a, b AccessRequest) int { return b.LastAt.Compare(a.LastAt) })
	if len(out) > limit {
		out = out[:limit]
	}
	return out, nil
}

func (d *MemoryDirectory) DismissAccess(_ context.Context, provider, subject, by, reason string, at time.Time) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	r, ok := d.requests[[2]string{provider, subject}]
	if !ok || r.dismissed {
		return ErrAccessRequestNotFound
	}
	r.dismissed = true
	d.audit(AuditAccessDismiss, UserAuditSubject(provider, subject, r.Email), by, at,
		map[string]any{"provider": provider, "subject": subject, "email": r.Email, "reason": reason})
	return nil
}
