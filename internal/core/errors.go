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
)
