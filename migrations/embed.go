package migrations

import "embed"

// FS holds the SQL migrations in lexical order.
//
//go:embed *.sql
var FS embed.FS
