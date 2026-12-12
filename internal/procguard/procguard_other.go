//go:build !linux

package procguard

// Protect is a no-op outside Linux; the scan worker runs only in Linux containers.
func Protect() error { return nil }
