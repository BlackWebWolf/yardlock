package procguard

import (
	"fmt"
	"syscall"
)

const prSetDumpable = 4

// Protect marks the process non-dumpable: same-uid processes without CAP_SYS_PTRACE can no longer
// ptrace it or read /proc/<pid>/{mem,environ,fd}, and it writes no core dumps. Children reset the
// flag at exec, so it limits what they can read here, not what they do.
func Protect() error {
	if _, _, errno := syscall.RawSyscall(syscall.SYS_PRCTL, prSetDumpable, 0, 0); errno != 0 {
		return fmt.Errorf("prctl(PR_SET_DUMPABLE, 0): %w", errno)
	}
	return nil
}
