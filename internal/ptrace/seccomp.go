package ptrace

import (
	"encoding/binary"
	"fmt"
	"unsafe"

	"golang.org/x/sys/unix"
)

// buildFilter compiles a classic-BPF seccomp program that returns
// SECCOMP_RET_TRACE for the selected syscall numbers and ALLOW for the rest.
//
// The program only inspects arch and nr. That matters: since Linux 5.11 the
// kernel pre-computes, per syscall number, whether such a filter always
// allows, and skips running it entirely for those numbers. Untraced syscalls
// therefore cost nothing, and the shape of the program below (linear range
// checks, three instructions per range) only matters for traced calls, which
// pay a ptrace stop anyway.
func buildFilter(selected []bool) []unix.SockFilter {
	stmt := func(code uint16, k uint32) unix.SockFilter { return unix.SockFilter{Code: code, K: k} }
	jump := func(code uint16, k uint32, jt, jf uint8) unix.SockFilter {
		return unix.SockFilter{Code: code, Jt: jt, Jf: jf, K: k}
	}
	const (
		ld    = unix.BPF_LD | unix.BPF_W | unix.BPF_ABS
		jeq   = unix.BPF_JMP | unix.BPF_JEQ | unix.BPF_K
		jge   = unix.BPF_JMP | unix.BPF_JGE | unix.BPF_K
		jgt   = unix.BPF_JMP | unix.BPF_JGT | unix.BPF_K
		ret   = unix.BPF_RET | unix.BPF_K
		trace = unix.SECCOMP_RET_TRACE
		allow = unix.SECCOMP_RET_ALLOW
	)
	prog := []unix.SockFilter{
		stmt(ld, 4), // seccomp_data.arch
		// Foreign-ABI (i386) syscalls use other numbers: trace them all.
		jump(jeq, unix.AUDIT_ARCH_X86_64, 1, 0),
		stmt(ret, trace),
		stmt(ld, 0), // seccomp_data.nr
		// x32 ABI numbers carry bit 30: trace them too.
		jump(jge, 0x40000000, 0, 1),
		stmt(ret, trace),
	}
	for lo := 0; lo < len(selected); {
		if !selected[lo] {
			lo++
			continue
		}
		hi := lo
		for hi+1 < len(selected) && selected[hi+1] {
			hi++
		}
		prog = append(prog,
			jump(jge, uint32(lo), 0, 2), // nr < lo: next range
			jump(jgt, uint32(hi), 1, 0), // nr > hi: next range
			stmt(ret, trace))
		lo = hi + 1
	}
	// Numbers beyond the table (new syscalls) are traced: unknown is interesting.
	prog = append(prog, jump(jge, uint32(len(selected)), 0, 1), stmt(ret, trace), stmt(ret, allow))
	return prog
}

// inject runs one syscall inside a tracee stopped at a syscall-entry stop by
// hijacking the syscall it was about to make: substitute ours, let it
// complete, then rewind the instruction pointer so the original syscall
// instruction runs again with its original registers.
func inject(tid int, saved *unix.PtraceRegs, nr uint64, args ...uint64) (int64, error) {
	r := *saved
	r.Orig_rax, r.Rax = nr, nr
	slots := []*uint64{&r.Rdi, &r.Rsi, &r.Rdx, &r.R10, &r.R8, &r.R9}
	for i, a := range args {
		*slots[i] = a
	}
	if err := unix.PtraceSetRegs(tid, &r); err != nil {
		return 0, err
	}
	if err := toSyscall(tid, 0); err != nil {
		return 0, err
	}
	if _, ws, err := wait4(tid); err != nil || ws.StopSignal() != syscallTrap {
		return 0, fmt.Errorf("ptrace: injected syscall %d did not reach its exit stop (%v, %v)", nr, ws, err)
	}
	var out unix.PtraceRegs
	if err := unix.PtraceGetRegs(tid, &out); err != nil {
		return 0, err
	}
	back := *saved
	back.Rip -= 2 // the syscall instruction is 2 bytes: 0f 05
	back.Rax = saved.Orig_rax
	if err := unix.PtraceSetRegs(tid, &back); err != nil {
		return 0, err
	}
	// Re-run the original syscall up to its entry stop again.
	if err := toSyscall(tid, 0); err != nil {
		return 0, err
	}
	if _, ws, err := wait4(tid); err != nil || ws.StopSignal() != syscallTrap {
		return 0, fmt.Errorf("ptrace: tracee did not re-enter its syscall (%v, %v)", ws, err)
	}
	return int64(out.Rax), nil
}

// installFilter injects prctl(PR_SET_NO_NEW_PRIVS) and
// seccomp(SECCOMP_SET_MODE_FILTER, TSYNC) into a tracee stopped at a
// syscall-entry stop. TSYNC applies the filter to every thread of the process;
// children and exec'd images inherit it.
func installFilter(tid int, filter []unix.SockFilter) error {
	var saved unix.PtraceRegs
	if err := unix.PtraceGetRegs(tid, &saved); err != nil {
		return err
	}
	// Stage struct sock_fprog and the instructions well below the stack
	// pointer, past the 128-byte red zone the interrupted code may be using.
	base := (saved.Rsp - 128 - 16 - uint64(len(filter))*8 - 64) &^ 15
	buf := make([]byte, 16+len(filter)*8)
	binary.LittleEndian.PutUint16(buf, uint16(len(filter)))
	binary.LittleEndian.PutUint64(buf[8:], base+16)
	copy(buf[16:], unsafe.Slice((*byte)(unsafe.Pointer(&filter[0])), len(filter)*8))
	local := []unix.Iovec{{Base: &buf[0], Len: uint64(len(buf))}}
	remote := []unix.RemoteIovec{{Base: uintptr(base), Len: len(buf)}}
	if _, err := unix.ProcessVMWritev(tid, local, remote, 0); err != nil {
		return fmt.Errorf("ptrace: staging seccomp filter: %w", err)
	}
	if rc, err := inject(tid, &saved, unix.SYS_PRCTL, unix.PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0); err != nil || rc != 0 {
		return fmt.Errorf("ptrace: prctl(PR_SET_NO_NEW_PRIVS) = %d: %v", rc, err)
	}
	rc, err := inject(tid, &saved, unix.SYS_SECCOMP, unix.SECCOMP_SET_MODE_FILTER,
		unix.SECCOMP_FILTER_FLAG_TSYNC, base)
	if err != nil || rc != 0 {
		return fmt.Errorf("ptrace: seccomp(SET_MODE_FILTER) = %d: %v", rc, err)
	}
	return nil
}
