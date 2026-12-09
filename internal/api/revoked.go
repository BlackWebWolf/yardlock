package api

import (
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/BlackWebWolf/yardlock/internal/core"
)

const codeVersionRevoked = "version_revoked"

type refusedItem struct {
	Index   int         `json:"index"`
	Format  core.Format `json:"format"`
	Package string      `json:"package"`
	Version string      `json:"version"`
	Message string      `json:"message"`
}

// revokedError refuses a whole request because some of its versions are revoked (ADR 0004).
type revokedError struct{ items []refusedItem }

func (e *revokedError) Error() string {
	if len(e.items) == 1 {
		return e.items[0].Message
	}
	parts := make([]string, len(e.items))
	for i, it := range e.items {
		parts[i] = fmt.Sprintf("items[%d]: %s", it.Index, it.Message)
	}
	return fmt.Sprintf("%d items are revoked, nothing was requested. %s", len(e.items), strings.Join(parts, " "))
}

// revocation is who revoked a version, when and why. The reason is approver-entered text that the UI
// already shows on the version page to every authenticated principal.
type revocation struct {
	At     time.Time
	By     string
	Reason string
}

func (a *API) revocationOf(r *http.Request, v core.Version) (revocation, error) {
	ds, err := a.cat.ListDecisions(r.Context(), v.ID)
	if err != nil {
		return revocation{}, err
	}
	rv := revocation{At: v.StateChangedAt}
	for _, d := range ds {
		if d.Kind == core.DecisionRevoke {
			rv = revocation{At: d.DecidedAt, By: d.Decider.Subject, Reason: d.Reason}
		}
	}
	return rv, nil
}

// revokedMessage names the revoked version, when, by whom and why.
func (a *API) revokedMessage(r *http.Request, v core.Version, asked string) (string, error) {
	rv, err := a.revocationOf(r, v)
	if err != nil {
		return "", err
	}
	name := v.Name
	if asked != v.Name {
		name = asked + " (" + v.Name + ")"
	}
	msg := fmt.Sprintf("%s %s was revoked on %s", v.Ref, name, rv.At.UTC().Format("2006-01-02 15:04 UTC"))
	if rv.By != "" {
		msg += " by " + rv.By
	}
	if rv.Reason != "" {
		msg += ": " + rv.Reason
	}
	return msg + ". Revoked versions cannot be requested again.", nil
}
