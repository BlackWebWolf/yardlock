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
	maxUsersLimit  = 200
	maxReasonBytes = 512
)

func (rt *Routes) mountUsers(r core.Router) {
	if rt.Directory == nil || rt.Sessions == nil {
		return
	}
	r.Handle("/api/v1/admin/users", rt.Protect(method(http.MethodGet, rt.listUsers)))
	r.Handle("/api/v1/admin/users/events", rt.Protect(method(http.MethodGet, rt.userEvents)))
	r.Handle("/api/v1/admin/users/groups/assign", rt.Protect(method(http.MethodPost, rt.changeGroup(true))))
	r.Handle("/api/v1/admin/users/groups/remove", rt.Protect(method(http.MethodPost, rt.changeGroup(false))))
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
		Pending: u.Subject == "", LastSeenAt: u.LastSeen, Groups: []groupView{},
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

func (rt *Routes) assignable(r *http.Request) ([]string, error) {
	var known []string
	if rt.KnownGroups != nil {
		var err error
		if known, err = rt.KnownGroups(r.Context()); err != nil {
			return nil, err
		}
	}
	out := slices.DeleteFunc(slices.Clone(known), func(g string) bool { return g == "" || slices.Contains(rt.AdminGroups, g) })
	slices.Sort(out)
	return slices.Compact(out), nil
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
	groups, err := rt.assignable(r)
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
		"users": out, "assignable_groups": orEmpty(groups), "admin_groups": orEmpty(rt.AdminGroups), "providers": providers,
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
	provider, email := q.Get("provider"), NormalizeEmail(q.Get("email"))
	if !rt.validProvider(provider) || !validEmail(email) {
		writeError(w, http.StatusBadRequest, "invalid", "provider and email are required")
		return
	}
	evs, err := rt.Directory.Events(r.Context(), provider, email, 100)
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

type groupChange struct {
	Provider string `json:"provider"`
	Email    string `json:"email"`
	Group    string `json:"group"`
	Reason   string `json:"reason"`
}

func (rt *Routes) changeGroup(assign bool) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		p, ok := rt.admin(w, r)
		if !ok {
			return
		}
		var body groupChange
		dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxRevokeBody))
		dec.DisallowUnknownFields()
		if err := dec.Decode(&body); err != nil {
			writeError(w, http.StatusBadRequest, "invalid", "body needs provider, email, group and reason")
			return
		}
		body.Email, body.Reason = NormalizeEmail(body.Email), strings.TrimSpace(body.Reason)
		switch {
		case !rt.validProvider(body.Provider):
			writeError(w, http.StatusBadRequest, "invalid", "unknown provider")
			return
		case !validEmail(body.Email):
			writeError(w, http.StatusBadRequest, "invalid", "email is not a valid address")
			return
		case body.Reason == "" || len(body.Reason) > maxReasonBytes:
			writeError(w, http.StatusBadRequest, "invalid", "a reason (at most 512 bytes) is required")
			return
		case slices.Contains(rt.AdminGroups, body.Group):
			writeError(w, http.StatusForbidden, "group_not_assignable", "admin groups come from configuration or the IdP only")
			return
		}
		if self, err := rt.isSelf(r, p, body.Email); err != nil {
			rt.storeError(w, err)
			return
		} else if self {
			writeError(w, http.StatusConflict, "self_assignment", "admins cannot change their own groups")
			return
		}
		a := GroupAssignment{Provider: body.Provider, Email: body.Email, Group: body.Group, By: p.Subject, Reason: body.Reason, At: rt.Sessions.Now().UTC()}
		var err error
		if assign {
			groups, gerr := rt.assignable(r)
			if gerr != nil {
				writeError(w, http.StatusInternalServerError, "internal", "internal error")
				return
			}
			if !slices.Contains(groups, body.Group) {
				writeError(w, http.StatusBadRequest, "invalid", "unknown group: assign one of the groups the configuration uses")
				return
			}
			_, err = rt.Directory.Assign(r.Context(), a)
		} else {
			err = rt.Directory.Unassign(r.Context(), a)
		}
		if errors.Is(err, ErrAssignmentNotFound) {
			writeError(w, http.StatusNotFound, "not_found", "the group is not assigned to this user here")
			return
		}
		if err != nil {
			rt.storeError(w, err)
			return
		}
		u, err := rt.userOf(r, body.Provider, body.Email)
		if err != nil {
			rt.storeError(w, err)
			return
		}
		writeJSON(w, map[string]any{"user": u})
	}
}

// isSelf: the caller's own identity, or any identity with the caller's email, counts as self.
func (rt *Routes) isSelf(r *http.Request, p core.Principal, email string) (bool, error) {
	if NormalizeEmail(p.Display) == email {
		return true, nil
	}
	_, own, ok, err := rt.Directory.Identity(r.Context(), p.Subject)
	if err != nil {
		return false, err
	}
	return ok && own == email, nil
}

func (rt *Routes) userOf(r *http.Request, provider, email string) (userView, error) {
	users, err := rt.Directory.Users(r.Context(), email, maxUsersLimit)
	if err != nil {
		return userView{}, err
	}
	for _, u := range users {
		if u.Provider == provider && u.Email == email {
			return viewUser(u), nil
		}
	}
	return userView{Provider: provider, Email: email, Pending: true, Groups: []groupView{}}, nil
}
