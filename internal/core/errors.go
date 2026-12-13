package core

import "errors"

var (
	ErrNotFound          = errors.New("not found")
	ErrAlreadyExists     = errors.New("already exists")
	ErrInvalid           = errors.New("invalid argument")
	ErrInvalidTransition = errors.New("invalid state transition")
	ErrNotApproved       = errors.New("version not approved for feed")
	ErrDigestMismatch    = errors.New("upstream bytes differ from pinned digest")
	ErrSelfApproval      = errors.New("requester cannot decide own request")
	ErrUnauthenticated   = errors.New("unauthenticated")
	ErrForbidden         = errors.New("forbidden")
	ErrConflict          = errors.New("concurrent modification")
	ErrUpstream          = errors.New("upstream unavailable")
	ErrAuditChainBroken  = errors.New("audit hash chain broken")
	// ErrScansMissing refuses a person's approval of a version no check has reported on (DecideInput.OverrideScans).
	ErrScansMissing = errors.New("no scan verdicts for the version")
	// ErrHeld refuses a person's approval of a chain step while its release-age hold runs; policy decides it after.
	ErrHeld = errors.New("held by the release-age gate")
	// ErrStepNotOpen refuses a decision in a feed the request's chain has not reached yet.
	ErrStepNotOpen = errors.New("chain step not open yet")
)
