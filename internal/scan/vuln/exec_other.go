//go:build !unix

package vuln

import "os/exec"

// killProcessGroup keeps exec's default cancel (kill the process). Scanners run on Linux; this only lets the
// yardlock CLI build for Windows.
func killProcessGroup(*exec.Cmd) {}
