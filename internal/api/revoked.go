package api

import (
	"fmt"
	"net/http"
	"strings"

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

// revokedMessage names the revoked version, when, by whom and why. The revoke reason is approver-entered
// text that the UI already shows on the version page to every authenticated principal.
func (a *API) revokedMessage(r *http.Request, v core.Version, asked string) (string, error) {
	ds, err := a.cat.ListDecisions(r.Context(), v.ID)
	if err != nil {
		return "", err
	}
	name := v.Name
	if asked != v.Name {
		name = asked + " (" + v.Name + ")"
	}
	at, who, why := v.StateChangedAt, "", ""
	for _, d := range ds {
		if d.Kind == core.DecisionRevoke {
			at, who, why = d.DecidedAt, d.Decider.Subject, d.Reason
		}
	}
	msg := fmt.Sprintf("%s %s was revoked on %s", v.Ref, name, at.UTC().Format("2006-01-02 15:04 UTC"))
	if who != "" {
		msg += " by " + who
	}
	if why != "" {
		msg += ": " + why
	}
	return msg + ". Revoked versions cannot be requested again.", nil
}
