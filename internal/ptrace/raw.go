// Package ptrace runs and watches processes with ptrace(2).
//
// It has two jobs. It is faultline's crash catcher for every backend: a fatal
// signal is reported to the tracer before the kernel acts on it, so the whole
// process can be frozen and examined intact. And it is the unprivileged
// syscall recorder: a seccomp filter injected into the tracee makes only the
// selected syscalls stop, so untraced calls run at full speed.
package ptrace

import (
	"unsafe"

	"golang.org/x/sys/unix"
)

const (
	optSysGood   = 0x1
	optFork      = 0x2
	optVfork     = 0x4
	optClone     = 0x8
	optExec      = 0x10
	optExit      = 0x40
	optSeccomp   = 0x80
	optExitKill  = 0x100000
	syscallTrap  = unix.SIGTRAP | 0x80
	getSysInfo   = 0x420e
	infoEntry    = 1
	infoExit     = 2
	infoSeccomp  = 3
	eventStop    = 0x80
	sysInfoBytes = 88
)

// sysInfo mirrors struct ptrace_syscall_info.
type sysInfo struct {
	Op    uint8
	_     uint8
	Flags uint16
	Arch  uint32
	IP    uint64
	SP    uint64
	// entry/seccomp: Nr, Args. exit: Nr holds rval, Args[0]&0xff is_error.
	Nr      uint64
	Args    [6]uint64
	RetData uint32
	_       uint32
}

func ptrace(req, pid int, addr, data uintptr) error {
	_, _, e := unix.Syscall6(unix.SYS_PTRACE, uintptr(req), uintptr(pid), addr, data, 0, 0)
	if e != 0 {
		return e
	}
	return nil
}

func syscallInfo(tid int, si *sysInfo) error {
	return ptrace(getSysInfo, tid, sysInfoBytes, uintptr(unsafe.Pointer(si)))
}

func seize(pid int, opts int) error { return ptrace(unix.PTRACE_SEIZE, pid, 0, uintptr(opts)) }

func cont(tid, sig int) error { return ptrace(unix.PTRACE_CONT, tid, 0, uintptr(sig)) }

func toSyscall(tid, sig int) error { return ptrace(unix.PTRACE_SYSCALL, tid, 0, uintptr(sig)) }

func listen(tid int) error { return ptrace(unix.PTRACE_LISTEN, tid, 0, 0) }

func interrupt(tid int) error { return ptrace(unix.PTRACE_INTERRUPT, tid, 0, 0) }

func detach(tid, sig int) error { return ptrace(unix.PTRACE_DETACH, tid, 0, uintptr(sig)) }

func eventMsg(tid int) uint64 {
	m, _ := unix.PtraceGetEventMsg(tid)
	return uint64(m)
}

// Siginfo is the subset of siginfo_t faultline reads.
type Siginfo struct {
	Signo int32
	Errno int32
	Code  int32
	_     int32
	// Union. For kill/tkill: pid, uid. For faults: addr.
	U [14]uint64
}

// Pid is si_pid for signals sent by a process.
func (s *Siginfo) Pid() int32 { return int32(s.U[0]) }

// UID is si_uid for signals sent by a process.
func (s *Siginfo) UID() uint32 { return uint32(s.U[0] >> 32) }

// Addr is si_addr for SIGSEGV/SIGBUS/SIGILL/SIGFPE/SIGTRAP.
func (s *Siginfo) Addr() uint64 { return s.U[0] }

func getSiginfo(tid int) (Siginfo, error) {
	var si Siginfo
	err := ptrace(unix.PTRACE_GETSIGINFO, tid, 0, uintptr(unsafe.Pointer(&si)))
	return si, err
}

// wait4 waits for any traced child (pid -1) or a specific one, across threads.
func wait4(pid int) (int, unix.WaitStatus, error) {
	var ws unix.WaitStatus
	for {
		p, err := unix.Wait4(pid, &ws, unix.WALL, nil)
		if err == unix.EINTR {
			continue
		}
		return p, ws, err
	}
}

// ptraceEvent extracts the PTRACE_EVENT_* code from a stop status.
func ptraceEvent(ws unix.WaitStatus) int { return int(ws>>16) & 0xff }
