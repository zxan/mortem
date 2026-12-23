// Package event is faultline's recording format: what one thread did, kept
// in a fixed-size ring that never allocates in steady state.
//
// The ring layout is shared bit-for-bit with the eBPF recorder (see
// bpf/recorder.bpf.c), so both recorders produce rings that decode with the
// same code and follow the same folding rule.
package event

import (
	"fmt"
	"strings"

	"github.com/zxan/faultline/internal/sys"
)

// Kind classifies an event.
type Kind uint16

const (
	Syscall Kind = iota
	// Signal: a signal was delivered to the thread. Args: signo, si_code,
	// sender pid, sender uid, si_addr. Cap[0]: sender comm when known.
	Signal
	// ThreadStart: a new thread or process was created by this thread.
	// Args: child tid, clone flags, 1 if it is a new process.
	ThreadStart
	// ThreadExit: the thread exited. Args: exit code.
	ThreadExit
	// Exec: the thread replaced its program image. Cap[0]: filename.
	Exec
	// OOMKill: the kernel's OOM killer chose this process.
	OOMKill
)

var kindNames = [...]string{"syscall", "signal", "thread_start", "thread_exit", "exec", "oom_kill"}

func (k Kind) String() string {
	if int(k) < len(kindNames) {
		return kindNames[k]
	}
	return fmt.Sprintf("kind_%d", k)
}

// Flags on an event.
const (
	FInflight uint16 = 1 << iota // syscall entered but has not returned
	FTrunc0                      // capture 0 was longer than kept
	FTrunc1
	FFault0 // capture 0 could not be read (bad pointer)
	FFault1
	// FRestart: the in-flight syscall was interrupted and will be restarted
	// (it returned ERESTART* to the kernel); its record continues on re-entry.
	FRestart
)

// nrRestartSyscall is restart_syscall(2), how the kernel resumes sleeps.
var nrRestartSyscall = uint16(sys.Number("restart_syscall"))

// Event is one decoded record.
type Event struct {
	TS    uint64 // CLOCK_MONOTONIC ns at entry (first occurrence when folded)
	TSEnd uint64 // ns at return (last occurrence); 0 while in flight
	Ret   int64
	Args  [6]uint64
	TID   uint32
	Count uint32 // >1 when identical consecutive calls were folded
	Nr    uint16
	Kind  Kind
	Flags uint16
	Cap   [2][]byte
}

// Spec returns the syscall spec for a syscall event.
func (e *Event) Spec() *sys.Spec { return sys.Lookup(int(e.Nr)) }

// Name is the syscall name, or the event kind.
func (e *Event) Name() string {
	if e.Kind == Syscall {
		return e.Spec().Name
	}
	return e.Kind.String()
}

// Failed reports whether a completed syscall returned an error.
func (e *Event) Failed() bool {
	return e.Kind == Syscall && e.Flags&FInflight == 0 && sys.IsError(e.Ret) && !sys.Restarted(e.Ret)
}

// Errno returns "ENOENT" etc. for failed syscalls, else "".
func (e *Event) Errno() string {
	if !e.Failed() {
		return ""
	}
	return sys.ErrnoName(e.Ret)
}

// Payload returns capture i in the form the formatter wants.
func (e *Event) Payload(i int) sys.Payload {
	return sys.Payload{
		Data:  e.Cap[i],
		Trunc: e.Flags&(FTrunc0<<i) != 0,
		Fault: e.Flags&(FFault0<<i) != 0,
	}
}

// Args returns the formatted arguments of a syscall event.
func (e *Event) FormatArgs() []string {
	return sys.FormatArgs(e.Spec(), e.Args, [2]sys.Payload{e.Payload(0), e.Payload(1)})
}

// Call renders the event on one line: "openat(AT_FDCWD, "/x", O_RDONLY) = -1 ENOENT (...)".
func (e *Event) Call() string {
	switch e.Kind {
	case Syscall:
		s := e.Spec()
		call := s.Name + "(" + strings.Join(e.FormatArgs(), ", ") + ")"
		if e.Flags&FInflight != 0 {
			if s.Ret == sys.RVoid {
				return call + " = ?"
			}
			return call + " <unfinished>"
		}
		return call + " = " + sys.FormatRet(s, e.Ret)
	case Signal:
		sig := int(e.Args[0])
		s := fmt.Sprintf("--- %s {si_code=%s", sys.SignalName(sig), sys.CodeName(sig, int32(e.Args[1])))
		if sys.FromUser(int32(e.Args[1])) {
			s += fmt.Sprintf(", si_pid=%d, si_uid=%d", int32(e.Args[2]), uint32(e.Args[3]))
			if len(e.Cap[0]) > 0 {
				s += fmt.Sprintf(" (%s)", e.Cap[0])
			}
		} else if sys.Synchronous(sig) {
			s += fmt.Sprintf(", si_addr=%#x", e.Args[4])
		}
		return s + "} ---"
	case ThreadStart:
		if e.Args[2] != 0 {
			return fmt.Sprintf("+++ process %d forked +++", e.Args[0])
		}
		return fmt.Sprintf("+++ thread %d started +++", e.Args[0])
	case ThreadExit:
		return fmt.Sprintf("+++ thread exited with %d +++", int32(e.Args[0]))
	case Exec:
		return fmt.Sprintf("+++ exec %s +++", sys.Quote(e.Cap[0], e.Flags&FTrunc0 != 0))
	case OOMKill:
		return "+++ chosen by the OOM killer +++"
	}
	return e.Kind.String()
}

// Duration is the time spent in the call (or across all folded calls).
func (e *Event) Duration() uint64 {
	if e.TSEnd < e.TS {
		return 0
	}
	return e.TSEnd - e.TS
}
