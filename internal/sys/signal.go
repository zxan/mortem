package sys

import (
	"strconv"

	"golang.org/x/sys/unix"
)

// SignalName returns "SIGSEGV" for 11. Real-time signals are named as strace
// does, from the kernel's first one: 33 (glibc's SIGSETXID) is SIGRT_1.
func SignalName(sig int) string {
	if sig >= 32 && sig <= 64 {
		return "SIGRT_" + strconv.Itoa(sig-32)
	}
	if n := unix.SignalName(unix.Signal(sig)); n != "" {
		return n
	}
	return "SIG" + strconv.Itoa(sig)
}

// SignalNumber is the inverse of SignalName for standard signals; 0 if unknown.
func SignalNumber(name string) int {
	return int(unix.SignalNum(name))
}

// Disposition is what the kernel does with a signal nobody handles.
type Disposition uint8

const (
	DispTerm Disposition = iota
	DispCore
	DispIgnore
	DispStop
	DispCont
)

// Default returns the default action for sig (signal(7)).
func Default(sig int) Disposition {
	switch unix.Signal(sig) {
	case unix.SIGQUIT, unix.SIGILL, unix.SIGTRAP, unix.SIGABRT, unix.SIGBUS, unix.SIGFPE,
		unix.SIGSEGV, unix.SIGXCPU, unix.SIGXFSZ, unix.SIGSYS:
		return DispCore
	case unix.SIGCHLD, unix.SIGURG, unix.SIGWINCH:
		return DispIgnore
	case unix.SIGSTOP, unix.SIGTSTP, unix.SIGTTIN, unix.SIGTTOU:
		return DispStop
	case unix.SIGCONT:
		return DispCont
	}
	return DispTerm
}

// Synchronous reports whether a signal is raised by the faulting instruction
// itself, so that si_addr and the registers describe the fault.
func Synchronous(sig int) bool {
	switch unix.Signal(sig) {
	case unix.SIGSEGV, unix.SIGBUS, unix.SIGFPE, unix.SIGILL, unix.SIGTRAP:
		return true
	}
	return false
}

// si_code values shared by all signals (include/uapi/asm-generic/siginfo.h).
const (
	SIUser   = 0
	SIKernel = 0x80
	SIQueue  = -1
	SITimer  = -2
	SITkill  = -6
)

var codeNames = map[unix.Signal][]string{
	unix.SIGSEGV: {1: "SEGV_MAPERR", 2: "SEGV_ACCERR", 3: "SEGV_BNDERR", 4: "SEGV_PKUERR",
		5: "SEGV_ACCADI", 6: "SEGV_ADIDERR", 7: "SEGV_ADIPERR", 8: "SEGV_MTEAERR",
		9: "SEGV_MTESERR", 10: "SEGV_CPERR"},
	unix.SIGBUS: {1: "BUS_ADRALN", 2: "BUS_ADRERR", 3: "BUS_OBJERR", 4: "BUS_MCEERR_AR",
		5: "BUS_MCEERR_AO"},
	unix.SIGFPE: {1: "FPE_INTDIV", 2: "FPE_INTOVF", 3: "FPE_FLTDIV", 4: "FPE_FLTOVF",
		5: "FPE_FLTUND", 6: "FPE_FLTRES", 7: "FPE_FLTINV", 8: "FPE_FLTSUB", 14: "FPE_FLTUNK",
		15: "FPE_CONDTRAP"},
	unix.SIGILL: {1: "ILL_ILLOPC", 2: "ILL_ILLOPN", 3: "ILL_ILLADR", 4: "ILL_ILLTRP",
		5: "ILL_PRVOPC", 6: "ILL_PRVREG", 7: "ILL_COPROC", 8: "ILL_BADSTK", 9: "ILL_BADIADDR"},
	unix.SIGTRAP: {1: "TRAP_BRKPT", 2: "TRAP_TRACE", 3: "TRAP_BRANCH", 4: "TRAP_HWBKPT",
		5: "TRAP_UNK"},
	unix.SIGCHLD: {1: "CLD_EXITED", 2: "CLD_KILLED", 3: "CLD_DUMPED", 4: "CLD_TRAPPED",
		5: "CLD_STOPPED", 6: "CLD_CONTINUED"},
	unix.SIGSYS: {1: "SYS_SECCOMP", 2: "SYS_USER_DISPATCH"},
}

// CodeName names a siginfo si_code for the given signal.
func CodeName(sig int, code int32) string {
	switch code {
	case SIUser:
		return "SI_USER"
	case SIKernel:
		return "SI_KERNEL"
	case SIQueue:
		return "SI_QUEUE"
	case SITimer:
		return "SI_TIMER"
	case -3:
		return "SI_MESGQ"
	case -4:
		return "SI_ASYNCIO"
	case -5:
		return "SI_SIGIO"
	case SITkill:
		return "SI_TKILL"
	}
	if names := codeNames[unix.Signal(sig)]; code > 0 && int(code) < len(names) && names[code] != "" {
		return names[code]
	}
	return strconv.Itoa(int(code))
}

// FromUser reports whether si_code says the signal was sent by a process
// (kill, tgkill, sigqueue) rather than raised by the kernel.
func FromUser(code int32) bool { return code <= 0 }
