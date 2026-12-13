package auth

import (
	"encoding/json"
	"errors"
	"net/http"
	"net/mail"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/BlackWebWolf/yardlock/internal/core"
)

const (
	maxUsersLimit   = 200
	maxReasonBytes  = 512
	maxSubjectBytes = 512
	maxGroupBytes   = 256
	maxGroupsPerSet = 64
)

// GroupInfo is a group the configuration uses and what membership grants, one short phrase per role.
type GroupInfo struct {
	Name   string
	Grants []string
}

type groupInfoView struct {
	Name   string   `json:"name"`
	Grants []string `json:"grants"`
	Admin  bool     `json:"admin"`
}

func (rt *Routes) mountUsers(r core.Router) {
	if rt.Directory == nil || rt.Sessions == nil {
		return
	}
	r.Handle("/api/v1/admin/users", rt.Protect(method(http.MethodGet, rt.listUsers)))
	r.Handle("/api/v1/admin/users/events", rt.Protect(method(http.MethodGet, rt.userEvents)))
	r.Handle("/api/v1/admin/users/groups/set", rt.Protect(method(http.MethodPost, rt.setGroups)))
	r.Handle("/api/v1/admin/users/access-requests", rt.Protect(method(http.MethodGet, rt.listAccessRequests)))
	r.Handle("/api/v1/admin/users/access-requests/grant", rt.Protect(method(http.MethodPost, rt.grantAccess)))
	r.Handle("/api/v1/admin/users/access-requests/dismiss", rt.Protect(method(http.MethodPost, rt.dismissAccess)))
}

type groupView struct {
	Name       string     `json:"name"`
	Sources    []string   `json:"sources"`
	AssignedBy string     `json:"assigned_by,omitempty"`
	AssignedAt *time.Time `json:"assigned_at,omitempty"`
	Reason     string     `json:"reason,omitempty"`
}

type userView struct {
	Provider      string      `json:"provider"`
	Email         string      `json:"email"`
	Subject       string      `json:"subject,omitempty"`
	Display       string      `json:"display,omitempty"`
	EmailVerified bool        `json:"email_verified"`
	Pending       bool        `json:"pending"`
	LastSeenAt    *time.Time  `json:"last_seen_at,omitempty"`
	Groups        []groupView `json:"groups"`
}

func viewUser(u DirectoryUser) userView {
	v := userView{
		Provider: u.Provider, Email: u.Email, Subject: u.Subject, Display: u.Display, EmailVerified: u.EmailVerified,
		Pending: u.LastSeen == nil, LastSeenAt: u.LastSeen, Groups: []groupView{},
	}
	idx := map[string]int{}
	add := func(name, src string) *groupView {
		i, ok := idx[name]
		if !ok {
			i = len(v.Groups)
			idx[name] = i
			v.Groups = append(v.Groups, groupView{Name: name})
		}
		g := &v.Groups[i]
		if !slices.Contains(g.Sources, src) {
			g.Sources = append(g.Sources, src)
		}
		return g
	}
	for _, g := range u.IdPGroups {
		add(g, SourceIdP)
	}
	for _, g := range u.StaticGroups {
		add(g, SourceStatic)
	}
	for _, a := range u.Assignments {
		g := add(a.Group, SourceAssigned)
		at := a.At
		g.AssignedBy, g.AssignedAt, g.Reason = a.By, &at, a.Reason
	}
	slices.SortFunc(v.Groups, func(a, b groupView) int { return strings.Compare(a.Name, b.Name) })
	return v
}

// admin returns the caller when it is a signed-in member of an admin group.
func (rt *Routes) admin(w http.ResponseWriter, r *http.Request) (core.Principal, bool) {
	p, ok := userPrincipal(w, r)
	if !ok {
		return p, false
	}
	if !rt.isAdmin(p) {
		writeError(w, http.StatusForbidden, "forbidden", "managing users requires one of the admin groups")
		return p, false
	}
	return p, true
}

// catalog lists the assignable groups: every group the configuration uses, admin groups included.
func (rt *Routes) catalog(r *http.Request) ([]groupInfoView, error) {
	var infos []GroupInfo
	if rt.Groups != nil {
		var err error
		if infos, err = rt.Groups(r.Context()); err != nil {
			return nil, err
		}
	}
	idx := map[string]int{}
	out := []groupInfoView{}
	for _, gi := range infos {
		if gi.Name == "" {
			continue
		}
		i, ok := idx[gi.Name]
		if !ok {
			i = len(out)
			idx[gi.Name] = i
			out = append(out, groupInfoView{Name: gi.Name, Grants: []string{}, Admin: slices.Contains(rt.AdminGroups, gi.Name)})
		}
		out[i].Grants = union(out[i].Grants, gi.Grants)
	}
	slices.SortFunc(out, func(a, b groupInfoView) int { return strings.Compare(a.Name, b.Name) })
	return out, nil
}

func (rt *Routes) assignable(r *http.Request) (map[string]bool, error) {
	c, err := rt.catalog(r)
	if err != nil {
		return nil, err
	}
	out := make(map[string]bool, len(c))
	for _, g := range c {
		out[g.Name] = true
	}
	return out, nil
}

func (rt *Routes) providerIDs() []string {
	ids := make([]string, 0, len(rt.Logins))
	for _, l := range rt.Logins {
		ids = append(ids, l.ID())
	}
	return ids
}

func (rt *Routes) listUsers(w http.ResponseWriter, r *http.Request) {
	if _, ok := rt.admin(w, r); !ok {
		return
	}
	limit := 50
	if s := r.URL.Query().Get("limit"); s != "" {
		n, err := strconv.Atoi(s)
		if err != nil || n < 1 || n > maxUsersLimit {
			writeError(w, http.StatusBadRequest, "invalid", "limit must be within [1, 200]")
			return
		}
		limit = n
	}
	q := strings.TrimSpace(r.URL.Query().Get("q"))
	if len(q) > 256 {
		writeError(w, http.StatusBadRequest, "invalid", "query too long")
		return
	}
	users, err := rt.Directory.Users(r.Context(), q, limit)
	if err != nil {
		rt.storeError(w, err)
		return
	}
	groups, err := rt.catalog(r)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "internal", "internal error")
		return
	}
	out := make([]userView, 0, len(users))
	for _, u := range users {
		out = append(out, viewUser(u))
	}
	providers := make([]providerView, 0, len(rt.Logins))
	for _, l := range rt.Logins {
		providers = append(providers, providerView{ID: l.ID(), Name: l.Name(), Kind: l.Kind()})
	}
	writeJSON(w, map[string]any{
		"users": out, "groups": groups, "providers": providers,
	})
}

func orEmpty(s []string) []string {
	if s == nil {
		return []string{}
	}
	return s
}

func writeJSON(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	_ = json.NewEncoder(w).Encode(v)
}

func (rt *Routes) validProvider(id string) bool {
	return slices.ContainsFunc(rt.Logins, func(l *OIDCLogin) bool { return l.ID() == id })
}

func validEmail(e string) bool {
	a, err := mail.ParseAddress(e)
	return err == nil && a.Address == e && len(e) <= 320
}

func (rt *Routes) userEvents(w http.ResponseWriter, r *http.Request) {
	if _, ok := rt.admin(w, r); !ok {
		return
	}
	q := r.URL.Query()
	provider, email, subject := q.Get("provider"), NormalizeEmail(q.Get("email")), q.Get("subject")
	if !rt.validProvider(provider) || (email == "" && subject == "") || (email != "" && !validEmail(email)) || len(subject) > maxSubjectBytes {
		writeError(w, http.StatusBadRequest, "invalid", "provider and email or subject are required")
		return
	}
	evs, err := rt.Directory.Events(r.Context(), provider, email, subject, 100)
	if err != nil {
		rt.storeError(w, err)
		return
	}
	out := make([]map[string]any, 0, len(evs))
	for _, e := range evs {
		data := e.Data
		if data == nil {
			data = map[string]any{}
		}
		out = append(out, map[string]any{"seq": e.Seq, "at": e.At, "actor": e.Actor, "action": e.Action, "subject": e.Subject, "data": data})
	}
	writeJSON(w, map[string]any{"events": out})
}

type groupSet struct {
	Provider string   `json:"provider"`
	Email    string   `json:"email"`
	Subject  string   `json:"subject"`
	Groups   []string `json:"groups"`
	Reason   string   `json:"reason"`
}

func decodeBody(w http.ResponseWriter, r *http.Request, v any) bool {
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxRevokeBody))
	dec.DisallowUnknownFields()
	return dec.Decode(v) == nil
}

func validGroups(groups []string) bool {
	if len(groups) > maxGroupsPerSet {
		return false
	}
	for i, g := range groups {
		if g == "" || len(g) > maxGroupBytes || slices.Contains(groups[:i], g) {
			return false
		}
	}
	return true
}

// changeGroups applies c with the admin guardrails and answers the user after the change.
func (rt *Routes) changeGroups(w http.ResponseWriter, r *http.Request, c GroupChange) {
	known, err := rt.assignable(r)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "internal", "internal error")
		return
	}
	for _, g := range c.Add {
		if !known[g] {
			writeError(w, http.StatusBadRequest, "group_not_assignable", "unknown group: assign one of the groups the configuration uses")
			return
		}
	}
	c.AdminGroups, c.AdminProviders = rt.AdminGroups, rt.providerIDs()
	res, err := rt.Directory.ChangeGroups(r.Context(), c)
	switch {
	case errors.Is(err, ErrLastAdmin):
		writeError(w, http.StatusConflict, "last_admin", "this is the last admin who can sign in: grant admin to someone else first")
		return
	case errors.Is(err, ErrAccessRequestNotFound):
		writeError(w, http.StatusNotFound, "not_found", "no open access request for this user")
		return
	case err != nil:
		rt.storeError(w, err)
		return
	}
	email := c.Email
	if c.Subject != "" {
		if _, e, ok, err := rt.Directory.Identity(r.Context(), c.Subject); err != nil {
			rt.storeError(w, err)
			return
		} else if ok {
			email = e
		}
	}
	u, err := rt.userOf(r, c.Provider, email, c.Subject)
	if err != nil {
		rt.storeError(w, err)
		return
	}
	writeJSON(w, map[string]any{"user": u, "added": orEmpty(res.Added), "removed": orEmpty(res.Removed)})
}

func (rt *Routes) setGroups(w http.ResponseWriter, r *http.Request) {
	p, ok := rt.admin(w, r)
	if !ok {
		return
	}
	var body groupSet
	if !decodeBody(w, r, &body) || body.Groups == nil {
		writeError(w, http.StatusBadRequest, "invalid", "body needs provider, email or subject, groups and reason")
		return
	}
	body.Email, body.Reason = NormalizeEmail(body.Email), strings.TrimSpace(body.Reason)
	switch {
	case !rt.validProvider(body.Provider):
		writeError(w, http.StatusBadRequest, "invalid", "unknown provider")
		return
	case (body.Subject == "" || body.Email != "") && !validEmail(body.Email), len(body.Subject) > maxSubjectBytes:
		writeError(w, http.StatusBadRequest, "invalid", "email is not a valid address")
		return
	case body.Reason == "" || len(body.Reason) > maxReasonBytes:
		writeError(w, http.StatusBadRequest, "invalid", "a reason (at most 512 bytes) is required")
		return
	case !validGroups(body.Groups):
		writeError(w, http.StatusBadRequest, "invalid", "groups must be distinct names (at most 64)")
		return
	}
	if self, err := rt.isSelf(r, p, body.Email, body.Subject); err != nil {
		rt.storeError(w, err)
		return
	} else if self {
		writeError(w, http.StatusConflict, "self_assignment", "admins cannot change their own groups")
		return
	}
	c := GroupChange{Provider: body.Provider, Subject: body.Subject, Email: body.Email, By: p.Subject, Reason: body.Reason, At: rt.Sessions.Now().UTC()}
	if c.Subject != "" {
		prov, email, ok, err := rt.Directory.Identity(r.Context(), c.Subject)
		if err != nil {
			rt.storeError(w, err)
			return
		}
		if !ok || prov != c.Provider {
			writeError(w, http.StatusNotFound, "not_found", "unknown user")
			return
		}
		if c.Email == "" {
			c.Email = email
		}
	} else {
		// Without a subject an email names its single signed-in identity, else its unbound pre-assignment.
		subs, err := rt.Directory.Subjects(r.Context(), c.Provider, c.Email)
		if err != nil {
			rt.storeError(w, err)
			return
		}
		if len(subs) > 1 {
			writeError(w, http.StatusConflict, "ambiguous_email", "several accounts have signed in with this email: choose the user")
			return
		}
		if len(subs) == 1 {
			c.Subject = subs[0]
		}
	}
	current, err := rt.Directory.Assigned(r.Context(), c.Provider, c.Subject, c.Email, c.Subject == "")
	if err != nil {
		rt.storeError(w, err)
		return
	}
	for _, g := range body.Groups {
		if !slices.Contains(current, g) {
			c.Add = append(c.Add, g)
		}
	}
	for _, g := range current {
		if !slices.Contains(body.Groups, g) {
			c.Remove = append(c.Remove, g)
		}
	}
	rt.changeGroups(w, r, c)
}

// isSelf: the caller's own identity, or any identity with the caller's email, counts as self.
func (rt *Routes) isSelf(r *http.Request, p core.Principal, email, subject string) (bool, error) {
	if subject != "" && subject == p.Subject {
		return true, nil
	}
	if email == "" {
		return false, nil
	}
	if NormalizeEmail(p.Display) == email {
		return true, nil
	}
	_, own, ok, err := rt.Directory.Identity(r.Context(), p.Subject)
	if err != nil {
		return false, err
	}
	return ok && own == email, nil
}

func (rt *Routes) userOf(r *http.Request, provider, email, subject string) (userView, error) {
	users, err := rt.Directory.Users(r.Context(), email, maxUsersLimit)
	if err != nil {
		return userView{}, err
	}
	for _, u := range users {
		if u.Provider == provider && u.Subject == subject && (subject != "" || u.Email == email) {
			return viewUser(u), nil
		}
	}
	return userView{Provider: provider, Email: email, Subject: subject, Pending: true, Groups: []groupView{}}, nil
}

type accessRequestView struct {
	Provider       string    `json:"provider"`
	Subject        string    `json:"subject"`
	Email          string    `json:"email,omitempty"`
	Display        string    `json:"display,omitempty"`
	FirstAttemptAt time.Time `json:"first_attempt_at"`
	LastAttemptAt  time.Time `json:"last_attempt_at"`
	Attempts       int       `json:"attempts"`
}

func (rt *Routes) listAccessRequests(w http.ResponseWriter, r *http.Request) {
	if _, ok := rt.admin(w, r); !ok {
		return
	}
	reqs, err := rt.Directory.AccessRequests(r.Context(), maxUsersLimit)
	if err != nil {
		rt.storeError(w, err)
		return
	}
	out := make([]accessRequestView, 0, len(reqs))
	for _, q := range reqs {
		out = append(out, accessRequestView{
			Provider: q.Provider, Subject: q.Subject, Email: q.Email, Display: q.Display,
			FirstAttemptAt: q.FirstAt.UTC(), LastAttemptAt: q.LastAt.UTC(), Attempts: q.Attempts,
		})
	}
	writeJSON(w, map[string]any{"requests": out})
}

type accessDecision struct {
	Provider string   `json:"provider"`
	Subject  string   `json:"subject"`
	Groups   []string `json:"groups"`
	Reason   string   `json:"reason"`
}

func (rt *Routes) decodeAccess(w http.ResponseWriter, r *http.Request, grant bool) (core.Principal, accessDecision, bool) {
	p, ok := rt.admin(w, r)
	if !ok {
		return p, accessDecision{}, false
	}
	var body accessDecision
	if !decodeBody(w, r, &body) || (!grant && body.Groups != nil) || (grant && (len(body.Groups) == 0 || !validGroups(body.Groups))) {
		writeError(w, http.StatusBadRequest, "invalid", "body needs provider, subject, a reason and, to grant, at least one group")
		return p, body, false
	}
	body.Reason = strings.TrimSpace(body.Reason)
	switch {
	case !rt.validProvider(body.Provider):
		writeError(w, http.StatusBadRequest, "invalid", "unknown provider")
		return p, body, false
	case body.Subject == "" || len(body.Subject) > maxSubjectBytes:
		writeError(w, http.StatusBadRequest, "invalid", "subject is required")
		return p, body, false
	case (grant && body.Reason == "") || len(body.Reason) > maxReasonBytes:
		writeError(w, http.StatusBadRequest, "invalid", "a reason (at most 512 bytes) is required")
		return p, body, false
	case body.Subject == p.Subject:
		writeError(w, http.StatusConflict, "self_assignment", "admins cannot change their own groups")
		return p, body, false
	}
	return p, body, true
}

func (rt *Routes) accessError(w http.ResponseWriter, err error) {
	if errors.Is(err, ErrAccessRequestNotFound) {
		writeError(w, http.StatusNotFound, "not_found", "no open access request for this user")
		return
	}
	rt.storeError(w, err)
}

func (rt *Routes) grantAccess(w http.ResponseWriter, r *http.Request) {
	p, body, ok := rt.decodeAccess(w, r, true)
	if !ok {
		return
	}
	rt.changeGroups(w, r, GroupChange{Provider: body.Provider, Subject: body.Subject, Add: body.Groups, By: p.Subject, Reason: body.Reason,
		At: rt.Sessions.Now().UTC(), AccessRequest: true})
}

func (rt *Routes) dismissAccess(w http.ResponseWriter, r *http.Request) {
	p, body, ok := rt.decodeAccess(w, r, false)
	if !ok {
		return
	}
	if err := rt.Directory.DismissAccess(r.Context(), body.Provider, body.Subject, p.Subject, body.Reason, rt.Sessions.Now().UTC()); err != nil {
		rt.accessError(w, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}
