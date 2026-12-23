// Package analyze reads a report and says what happened: what kind of fault
// it was, which recorded events plausibly caused it, and what the rest of the
// process was doing. Every finding is tagged with its basis: observed facts
// are read from the process; inferences are heuristics and say so.
package analyze

import (
	"fmt"
	"regexp"
	"sort"
	"strconv"
	"strings"

	"golang.org/x/arch/x86/x86asm"

	"github.com/zxan/faultline/internal/report"
	"github.com/zxan/faultline/internal/sys"
)

// Context carries what the analyzer cannot get from the report itself.
type Context struct {
	Code    []byte                   // instruction bytes at the trigger thread's rip
	Operand []byte                   // memory at the faulting instruction's memory operand, if readable
	Section func(addr uint64) string // ELF section containing addr, "" if unknown
}

const nullPage = 0x10000 // default vm.mmap_min_addr: nothing is ever mapped below

type analyzer struct {
	r        *report.Report
	ctx      Context
	th       *report.Thread
	regs     map[string]report.Hex
	out      []report.Finding
	inst     *x86asm.Inst
	instAddr uint64
	used     map[int]bool // events already explained by a cause finding
}

// Run analyzes a report and returns its findings, most important first.
func Run(r *report.Report, ctx Context) []report.Finding {
	a := &analyzer{r: r, ctx: ctx, used: map[int]bool{}}
	for i := range r.Threads {
		if r.Threads[i].Trigger {
			a.th = &r.Threads[i]
			a.regs = a.th.Registers
		}
	}
	if len(ctx.Code) > 0 {
		if in, err := x86asm.Decode(ctx.Code, 64); err == nil {
			a.inst = &in
			a.instAddr = uint64(a.regs["rip"])
		}
	}
	switch r.Trigger.Kind {
	case "signal":
		a.signal()
	case "exit":
		a.exit()
	case "killed":
		a.killed()
	case "hang":
		a.hang()
	}
	a.fdChains()
	a.memoryChains()
	a.signalsBefore()
	a.children()
	a.suspects()
	a.blocked()
	sort.SliceStable(a.out, func(i, j int) bool {
		ki, kj := kindRank[a.out[i].Kind], kindRank[a.out[j].Kind]
		if ki != kj {
			return ki < kj
		}
		return a.out[i].Score > a.out[j].Score
	})
	return a.out
}

var kindRank = map[string]int{"fault": 0, "cause": 1, "context": 2}

func (a *analyzer) add(f report.Finding) { a.out = append(a.out, f) }

// ------------------------------------------------------------------ fault

func (a *analyzer) signal() {
	t := a.r.Trigger
	// A fault signal sent with kill(2) or raise(3) is not a fault: there is
	// no faulting instruction and no address.
	if sys.Synchronous(t.SigNo) && sys.FromUser(t.CodeNum) {
		a.terminated()
		return
	}
	switch t.Signal {
	case "SIGSEGV":
		a.segv()
	case "SIGBUS":
		a.bus()
	case "SIGFPE":
		a.fpe()
	case "SIGILL":
		a.ill()
	case "SIGABRT":
		a.abort()
	case "SIGTRAP":
		a.add(report.Finding{ID: "trap", Kind: "fault", Basis: report.Observed,
			Title:  "Breakpoint trap (SIGTRAP)",
			Detail: "An int3 instruction or a hardware breakpoint fired with no debugger attached: __builtin_debugtrap(), a stray breakpoint, or code patched at run time." + a.where()})
	case "SIGPIPE":
		a.sigpipe()
	case "SIGSYS":
		a.add(report.Finding{ID: "sigsys", Kind: "fault", Basis: report.Observed,
			Title:  "Killed for making a forbidden system call (SIGSYS)",
			Detail: "A seccomp filter rejected a syscall." + a.lastCallOf(a.r.Trigger.TID)})
	case "SIGXCPU", "SIGXFSZ":
		lim := map[string]string{"SIGXCPU": "CPU time (RLIMIT_CPU)", "SIGXFSZ": "file size (RLIMIT_FSIZE)"}[t.Signal]
		a.add(report.Finding{ID: "rlimit", Kind: "fault", Basis: report.Observed,
			Title: "Exceeded its " + lim + " limit"})
	default:
		a.terminated()
	}
}

func (a *analyzer) where() string {
	if f := a.firstUserFrame(); f != nil {
		return " The last frame in the program is " + frameText(f) + "."
	}
	return ""
}

// access is the memory operand of the faulting instruction.
type access struct {
	text  string // "dword ptr [rdi+0x10]"
	base  string
	bval  uint64
	ea    uint64
	write bool
	ok    bool // all registers needed were known
}

func (a *analyzer) memAccess() *access {
	if a.inst == nil {
		return nil
	}
	for i, arg := range a.inst.Args {
		m, ok := arg.(x86asm.Mem)
		if !ok {
			continue
		}
		acc := &access{text: x86asm.IntelSyntax(*a.inst, a.instAddr, nil), ok: true}
		ea := uint64(m.Disp)
		if m.Base != 0 {
			acc.base = regName(m.Base)
			v, ok := a.regs[acc.base]
			if m.Base == x86asm.RIP {
				v, ok = report.Hex(a.instAddr+uint64(a.inst.Len)), true
			}
			acc.bval, acc.ok = uint64(v), ok
			ea += uint64(v)
		}
		if m.Index != 0 {
			v, ok := a.regs[regName(m.Index)]
			acc.ok = acc.ok && ok
			ea += uint64(v) * uint64(m.Scale)
		}
		acc.ea = ea
		// Intel operand order: the destination comes first.
		acc.write = i == 0 && writesFirst(a.inst.Op)
		return acc
	}
	return nil
}

func writesFirst(op x86asm.Op) bool {
	switch op {
	case x86asm.CMP, x86asm.TEST, x86asm.PUSH, x86asm.CALL, x86asm.JMP, x86asm.UCOMISS,
		x86asm.UCOMISD, x86asm.COMISS, x86asm.COMISD, x86asm.BT, x86asm.PREFETCHT0,
		x86asm.PREFETCHT1, x86asm.PREFETCHT2, x86asm.PREFETCHNTA:
		return false
	}
	return true
}

// regName maps a decoder register to the 64-bit name used in reports.
func regName(r x86asm.Reg) string {
	n := strings.ToLower(r.String())
	full := map[string]string{"eax": "rax", "ebx": "rbx", "ecx": "rcx", "edx": "rdx", "esi": "rsi",
		"edi": "rdi", "ebp": "rbp", "esp": "rsp"}
	if f, ok := full[n]; ok {
		return f
	}
	if strings.HasPrefix(n, "r") && strings.HasSuffix(n, "d") {
		return strings.TrimSuffix(n, "d")
	}
	return n
}

func (a *analyzer) instDetail(acc *access) string {
	if acc == nil {
		return ""
	}
	s := fmt.Sprintf(" The faulting instruction is `%s`", acc.text)
	if acc.base != "" && acc.ok {
		s += fmt.Sprintf(", and %s = %#x", acc.base, acc.bval)
	}
	return s + "."
}

func (a *analyzer) segv() {
	t := a.r.Trigger
	addr := uint64(0)
	if t.Addr != nil {
		addr = uint64(*t.Addr)
	}
	rip := uint64(a.regs["rip"])
	acc := a.memAccess()
	ids := a.triggerEvents()

	if t.Code == "SI_KERNEL" {
		// General-protection fault: the kernel reports address 0, so
		// reconstruct it from the instruction.
		d := "The CPU refused the access outright (general protection fault); the kernel does not report an address for these."
		title := "General protection fault"
		if acc != nil && acc.ok && !canonical(acc.ea) {
			title = "Dereference of a non-canonical pointer"
			d = fmt.Sprintf("The instruction computes address %#x, which is not a valid x86-64 address (bits 47-63 must all match). This is the signature of a corrupted, uninitialised or already-freed pointer.", acc.ea)
			d += pointerPattern(acc.ea)
		}
		a.add(report.Finding{ID: "segv.gp", Kind: "fault", Basis: report.Observed, Title: title,
			Detail: d + a.instDetail(acc) + a.where(), Events: ids})
		return
	}
	if t.Code == "SEGV_PKUERR" || t.Code == "SEGV_CPERR" || t.Code == "SEGV_BNDERR" || t.Code == "SEGV_MTEAERR" || t.Code == "SEGV_MTESERR" {
		names := map[string]string{"SEGV_PKUERR": "a memory protection key", "SEGV_CPERR": "the shadow stack (control-flow protection)",
			"SEGV_BNDERR": "a bounds check", "SEGV_MTEAERR": "memory tagging", "SEGV_MTESERR": "memory tagging"}
		a.add(report.Finding{ID: "segv.hw", Kind: "fault", Basis: report.Observed,
			Title: "Access blocked by " + names[t.Code], Detail: a.where(), Events: ids})
		return
	}
	if rip == addr || (a.th != nil && len(a.th.Frames) > 1 && a.th.Frames[1].How == "badpc") {
		m := a.findMap(addr)
		title, d := "Jump to an unmapped address", "Execution continued at an address where no code is mapped: a corrupted function pointer or return address."
		switch {
		case addr < nullPage:
			title = "Call through a NULL function pointer"
			d = fmt.Sprintf("The program called a function pointer that was NULL (jumped to %#x).", addr)
		case m != nil && !strings.Contains(m.Perms, "x"):
			title = "Execution of non-executable memory"
			d = fmt.Sprintf("The program jumped into %s, which is data, not code: a corrupted function pointer or an overwritten return address.", mapDesc(m))
		}
		if a.th != nil && len(a.th.Frames) > 1 {
			d += " The call came from " + frameText(&a.th.Frames[1]) + "."
		}
		a.add(report.Finding{ID: "segv.jump", Kind: "fault", Basis: report.Observed, Title: title,
			Detail: d + pointerPattern(addr), Events: ids})
		return
	}
	if addr < nullPage {
		title := "NULL pointer dereference"
		d := "The program accessed memory at address 0"
		if addr != 0 {
			d = fmt.Sprintf("The program accessed address %#x, %d bytes past NULL: a field of a NULL structure pointer or an element of a NULL array", addr, addr)
		}
		d += "." + a.instDetail(acc)
		if a.inSystemLib() {
			d += a.blameCall()
		} else {
			d += a.where()
		}
		a.add(report.Finding{ID: "segv.null", Kind: "fault", Basis: report.Observed, Title: title, Detail: d, Events: ids})
		return
	}
	if a.stackOverflow(addr) {
		return
	}
	m := a.findMap(addr)
	if m == nil {
		d := fmt.Sprintf("Address %#x is not mapped in the process: a wild, uninitialised or dangling pointer.", addr)
		a.add(report.Finding{ID: "segv.wild", Kind: "fault", Basis: report.Observed,
			Title: "Invalid pointer dereference", Detail: d + pointerPattern(addr) + a.instDetail(acc) + a.where(), Events: ids})
		return
	}
	switch {
	case m.Perms == "---p" || m.Perms == "---s":
		a.add(report.Finding{ID: "segv.guard", Kind: "fault", Basis: report.Observed,
			Title:  "Access to a guard page",
			Detail: fmt.Sprintf("Address %#x lies in %s, an inaccessible (PROT_NONE) region. Such regions guard the ends of stacks and allocator arenas, so this is usually an overrun.", addr, mapDesc(m)) + a.instDetail(acc) + a.where(), Events: ids})
	case acc != nil && acc.write && !strings.Contains(m.Perms, "w"):
		title := "Write to read-only memory"
		d := fmt.Sprintf("Address %#x is in %s, which is mapped read-only.", addr, mapDesc(m))
		if a.ctx.Section != nil {
			if sec := a.ctx.Section(addr); sec != "" {
				d += fmt.Sprintf(" It belongs to the %s section", sec)
				if sec == ".rodata" {
					title = "Write to a string literal or other constant data"
					d += ", which holds string literals and const data: the program modified something the compiler placed in read-only memory"
				}
				d += "."
			}
		}
		a.add(report.Finding{ID: "segv.readonly", Kind: "fault", Basis: report.Observed, Title: title,
			Detail: d + a.instDetail(acc) + a.where(), Events: ids})
	default:
		a.add(report.Finding{ID: "segv.access", Kind: "fault", Basis: report.Observed,
			Title:  "Memory access violation",
			Detail: fmt.Sprintf("Address %#x is in %s (%s), but the access was not permitted.", addr, mapDesc(m), m.Perms) + a.instDetail(acc) + a.where(), Events: ids})
	}
}

func canonical(a uint64) bool {
	top := a >> 47
	return top == 0 || top == 0x1ffff
}

// pointerPattern recognises fill and poison values that betray where a bad
// pointer came from.
func pointerPattern(p uint64) string {
	if p == 0 {
		return ""
	}
	var b [8]byte
	ascii := 0
	for i := range b {
		b[i] = byte(p >> (8 * i))
		if b[i] >= 0x20 && b[i] < 0x7f {
			ascii++
		}
	}
	switch {
	case p&0xffffffff == 0xdeadbeef || p>>32 == 0xdeadbeef || p&0xffff_ffff_0000 == 0xdead_beef_0000:
		return " The value contains 0xdeadbeef, a conventional poison marker: the pointer was deliberately invalidated, or read from memory that was."
	case p == 0x5a5a5a5a5a5a5a5a || p == 0xa5a5a5a5a5a5a5a5 || p == 0xcccccccccccccccc || p == 0xcdcdcdcdcdcdcdcd || p == 0xbebebebebebebebe || p == 0xefefefefefefefef:
		return fmt.Sprintf(" %#x is an allocator or debugger fill pattern: the pointer was read from freed or uninitialised memory.", p)
	case ascii >= 6:
		return fmt.Sprintf(" Its bytes spell %q: text has overwritten a pointer, which points to a buffer overflow.", strings.TrimRight(string(b[:]), "\x00"))
	}
	return ""
}

func (a *analyzer) stackOverflow(addr uint64) bool {
	if a.th == nil {
		return false
	}
	sp := uint64(a.regs["rsp"])
	if addr > sp+4096 || sp-addr > 1<<20 && addr < sp {
		return false
	}
	m := a.findMap(addr)
	spm := a.findMap(sp)
	nearStack := m == nil || m.Perms == "---p" || (spm != nil && spm.Perms == "---p")
	if !nearStack {
		return false
	}
	d := fmt.Sprintf("The fault address %#x is just below the stack pointer (rsp = %#x) and outside any accessible stack memory: the thread ran out of stack.", addr, sp)
	if fn, n := a.recursion(); n >= 4 {
		d += fmt.Sprintf(" %s appears %d times in the top %d frames: unbounded or too-deep recursion.", fn, n, len(a.th.Frames))
	} else {
		d += " No obvious recursion in the recovered frames: look for very large stack arrays (VLAs, alloca) or a small thread stack size."
	}
	a.add(report.Finding{ID: "segv.stack", Kind: "fault", Basis: report.Observed, Title: "Stack overflow", Detail: d, Events: a.triggerEvents()})
	return true
}

func (a *analyzer) recursion() (string, int) {
	counts := map[string]int{}
	best, n := "", 0
	for _, f := range a.th.Frames {
		if f.Func == "" {
			continue
		}
		counts[f.Func]++
		if counts[f.Func] > n {
			best, n = f.Func, counts[f.Func]
		}
	}
	return best, n
}

func (a *analyzer) bus() {
	t := a.r.Trigger
	addr := uint64(0)
	if t.Addr != nil {
		addr = uint64(*t.Addr)
	}
	m := a.findMap(addr)
	switch {
	case t.Code == "BUS_ADRERR" && m != nil && strings.HasPrefix(m.Path, "/"):
		d := fmt.Sprintf("Address %#x is inside a mapping of %s, but beyond the end of the file: the file is shorter than the mapping (truncated after mmap, or mapped with a size larger than the file).", addr, m.Path)
		var evs []int
		for i := range a.r.Events {
			e := &a.r.Events[i]
			if (e.Name == "ftruncate" || e.Name == "truncate") && e.Errno == "" {
				evs = append(evs, i)
				a.used[i] = true
			}
		}
		if len(evs) > 0 {
			d += " The history shows the file being truncated."
		}
		a.add(report.Finding{ID: "bus.mmap", Kind: "fault", Basis: report.Observed, Title: "Access beyond the end of a memory-mapped file", Detail: d + a.where(), Events: evs})
	case t.Code == "BUS_ADRALN":
		a.add(report.Finding{ID: "bus.align", Kind: "fault", Basis: report.Observed, Title: "Misaligned memory access", Detail: a.instDetail(a.memAccess()) + a.where()})
	default:
		a.add(report.Finding{ID: "bus", Kind: "fault", Basis: report.Observed, Title: "Bus error (" + t.Code + ")", Detail: a.where()})
	}
}

func (a *analyzer) fpe() {
	t := a.r.Trigger
	if t.Code != "FPE_INTDIV" && t.Code != "FPE_INTOVF" {
		a.add(report.Finding{ID: "fpe.float", Kind: "fault", Basis: report.Observed, Title: "Floating-point exception (" + t.Code + ")", Detail: a.where()})
		return
	}
	title, d := "Integer division by zero", ""
	if a.inst != nil && (a.inst.Op == x86asm.DIV || a.inst.Op == x86asm.IDIV) {
		d = fmt.Sprintf(" The faulting instruction is `%s`", x86asm.IntelSyntax(*a.inst, a.instAddr, nil))
		var v uint64
		known := false
		switch arg := a.inst.Args[0].(type) {
		case x86asm.Reg:
			v, known = uint64(a.regs[regName(arg)]), true
			d += fmt.Sprintf(" and the divisor %s = %#x", strings.ToLower(arg.String()), v)
		case x86asm.Mem:
			if n := a.inst.MemBytes; n > 0 && n <= 8 && len(a.ctx.Operand) >= n {
				for i := n - 1; i >= 0; i-- {
					v = v<<8 | uint64(a.ctx.Operand[i])
				}
				known = true
				d += fmt.Sprintf(" and the divisor in memory is %d", v)
			}
		}
		if known && v != 0 && a.inst.Op == x86asm.IDIV {
			title = "Integer division overflow"
			d += ": the divisor is not zero, so this is the one overflowing case, the most negative integer divided by -1"
		}
		d += "."
	}
	a.add(report.Finding{ID: "fpe.div", Kind: "fault", Basis: report.Observed, Title: title, Detail: strings.TrimSpace(d + a.where())})
}

func (a *analyzer) ill() {
	if a.inst != nil && a.inst.Op == x86asm.UD2 {
		a.add(report.Finding{ID: "ill.trap", Kind: "fault", Basis: report.Observed,
			Title:  "Deliberate trap instruction (ud2)",
			Detail: "The program executed ud2, which compilers emit for __builtin_trap(), for reaching __builtin_unreachable(), and for sanitizer checks in trap mode (-fsanitize-trap): an invariant the compiler was told always holds did not." + a.where()})
		return
	}
	d := "The CPU could not execute the instruction at rip: code built for a newer CPU (e.g. AVX-512), or execution of corrupted code."
	if a.inst != nil {
		d += fmt.Sprintf(" The bytes decode as `%s`.", x86asm.IntelSyntax(*a.inst, a.instAddr, nil))
	}
	a.add(report.Finding{ID: "ill", Kind: "fault", Basis: report.Observed, Title: "Illegal instruction", Detail: d + a.where()})
}

var (
	assertRe  = regexp.MustCompile("(?m)^(.*?): (.+?):(\\d+): (.+?): Assertion `(.*)' failed\\.")
	terminate = regexp.MustCompile(`terminate called after throwing an instance of '([^']+)'(?:\s+what\(\):\s+(.*))?`)
	rustPanic = regexp.MustCompile(`thread '([^']*)' panicked at ([^\n]+)`)
)

func (a *analyzer) abort() {
	t := a.r.Trigger
	if t.Sender != nil && t.Sender.Pid != a.r.Process.Pid && t.Sender.Pid != 0 {
		a.terminated()
		return
	}
	msg := a.lastOutput(2, 1024)
	has := func(names ...string) bool {
		if a.th == nil {
			return false
		}
		for _, f := range a.th.Frames {
			for _, n := range names {
				if strings.Contains(f.Func, n) {
					return true
				}
			}
		}
		return false
	}
	out := a.outputEvents(2)
	f := report.Finding{Kind: "fault", Basis: report.Observed, Events: out}
	if gp := a.goPanic(); gp != nil { // GOTRACEBACK=crash
		a.add(*gp)
		return
	}
	switch {
	case has("__assert_fail", "__assert_perror_fail"):
		f.ID, f.Title = "abort.assert", "Assertion failed"
		if m := assertRe.FindStringSubmatch(msg); m != nil {
			f.Title = fmt.Sprintf("Assertion failed: %s", m[5])
			f.Detail = fmt.Sprintf("In %s at %s:%s.", m[4], m[2], m[3])
		}
	case has("__stack_chk_fail"):
		f.ID, f.Title = "abort.stackprotector", "Stack buffer overflow detected (stack protector)"
		f.Detail = "A function's stack canary was overwritten before it returned: a local array was written past its end. The function that returned is the one with the overflowing buffer."
		if fr := a.frameAfter("__stack_chk_fail"); fr != nil {
			f.Detail += " That function is " + frameText(fr) + "."
		}
	case has("__fortify_fail", "__chk_fail"):
		f.ID, f.Title = "abort.fortify", "Buffer overflow detected (_FORTIFY_SOURCE)"
		f.Detail = "A checked libc call (memcpy, strcpy, sprintf, read...) was asked to write past the end of its destination."
	case has("malloc_printerr") || strings.Contains(msg, "double free") || strings.Contains(msg, "corrupted") || strings.Contains(msg, "free(): invalid"):
		f.ID, f.Title = "abort.heap", "Heap corruption detected by the allocator"
		if line := firstLine(msg, "free", "malloc", "corrupted", "realloc", "double"); line != "" {
			f.Title = "Heap corruption: " + strings.TrimSpace(line)
		}
		f.Detail = "glibc's allocator found its own metadata inconsistent and aborted. The report points at the free/malloc that noticed, which is usually after the real bug: a double free, a write past an allocation, or use after free."
	case has("__cxa_throw", "std::terminate", "__verbose_terminate_handler", "__cxa_rethrow"):
		f.ID, f.Title = "abort.exception", "Uncaught C++ exception"
		if m := terminate.FindStringSubmatch(msg); m != nil {
			f.Title = "Uncaught C++ exception: " + m[1]
			if m[2] != "" {
				f.Detail = "what(): " + strings.TrimSpace(m[2]) + "."
			}
		}
		if fr := a.frameAfter("__cxa_throw"); fr != nil {
			f.Detail = strings.TrimSpace(f.Detail + " Thrown from " + frameText(fr) + ".")
		}
	case has("rust_panic", "core::panicking", "std::panicking") || rustPanic.MatchString(msg):
		f.ID, f.Title = "abort.rust", "Rust panic"
		if m := rustPanic.FindStringSubmatch(msg); m != nil {
			f.Title = fmt.Sprintf("Rust panic in thread '%s' at %s", m[1], strings.TrimSuffix(m[2], ":"))
		}
	default:
		f.ID, f.Title = "abort", "Program called abort()"
	}
	if msg != "" && f.ID != "abort.assert" {
		f.Detail = strings.TrimSpace(f.Detail + " Last output on stderr: " + strconv.Quote(lastLines(msg, 2)))
	}
	if fr := a.firstUserFrame(); fr != nil && f.ID != "abort.assert" && !strings.Contains(f.Detail, frameText(fr)) {
		f.Detail = strings.TrimSpace(f.Detail + " The last frame in the program is " + frameText(fr) + ".")
	}
	a.add(f)
}

func (a *analyzer) sigpipe() {
	f := report.Finding{ID: "sigpipe", Kind: "fault", Basis: report.Observed,
		Title:  "Wrote to a pipe or socket with no reader (SIGPIPE)",
		Detail: "The reading end was closed, and the default action for SIGPIPE is to die silently. Programs that write to pipes or sockets usually ignore SIGPIPE and handle EPIPE instead."}
	for i := len(a.r.Events) - 1; i >= 0; i-- {
		e := &a.r.Events[i]
		if e.Errno == "EPIPE" && e.TID == a.r.Trigger.TID {
			fd := fdArg(e)
			f.Detail += fmt.Sprintf(" The failing call was %s on fd %d%s.", e.Name, fd, a.fdTarget(fd))
			f.Events = []int{i}
			a.used[i] = true
			break
		}
	}
	a.add(f)
}

func (a *analyzer) terminated() {
	t := a.r.Trigger
	f := report.Finding{ID: "signal.term", Kind: "fault", Basis: report.Observed, Title: "Terminated by " + t.Signal}
	if t.Sender != nil {
		who := fmt.Sprintf("pid %d", t.Sender.Pid)
		if t.Sender.Comm != "" {
			who += " (" + t.Sender.Comm + ")"
		}
		if t.Sender.Pid == a.r.Process.Pid {
			who = "the process itself"
		}
		f.Detail = fmt.Sprintf("%s was sent by %s, uid %d.", t.Signal, who, t.Sender.UID)
	}
	if t.Signal == "SIGALRM" {
		f.Detail += " An alarm() or timer expired with no handler installed."
	}
	a.add(f)
}

func (a *analyzer) killed() {
	f := report.Finding{ID: "killed", Kind: "fault", Basis: report.Observed,
		Title:  "Killed by " + a.r.Trigger.Signal,
		Detail: "The process died without a chance to report its state, so there are no stacks, only the recorded history. SIGKILL comes from the kernel's OOM killer, a supervisor enforcing a timeout or memory limit, or kill -9."}
	for i := range a.r.Events {
		if a.r.Events[i].Kind == "oom_kill" {
			f.Title, f.Detail = "Killed by the kernel's OOM killer", "The kernel ran out of memory and chose this process to free it."
			f.Events = []int{i}
		}
	}
	a.add(f)
}

var (
	goPanicRe = regexp.MustCompile(`(?m)^(panic|fatal error): (.+)$`)
	goFrameRe = regexp.MustCompile(`goroutine \d+ \[running\]:\n([^\n]+)\n\t([^ \n]+)`)
)

// goPanic recognises a Go runtime panic or fatal error in the stderr output.
func (a *analyzer) goPanic() *report.Finding {
	out := a.lastOutput(2, 1<<20)
	m := goPanicRe.FindStringSubmatch(out)
	if m == nil {
		return nil
	}
	f := &report.Finding{ID: "go.panic", Kind: "fault", Basis: report.Observed, Events: a.outputEvents(2),
		Title: "Go " + map[string]string{"panic": "panic", "fatal error": "fatal error"}[m[1]] + ": " + m[2]}
	if fm := goFrameRe.FindStringSubmatch(out[strings.Index(out, m[0]):]); fm != nil {
		fn := strings.TrimSuffix(fm[1], "(...)")
		if i := strings.LastIndexByte(fn, '('); i > 0 {
			fn = fn[:i]
		}
		f.Detail = fmt.Sprintf("In %s at %s.", fn, fm[2])
	}
	if strings.Contains(m[2], "nil pointer dereference") {
		f.Detail = strings.TrimSpace(f.Detail + " The Go runtime caught the SIGSEGV and turned it into this panic.")
	}
	return f
}

func (a *analyzer) exit() {
	code := *a.r.Trigger.ExitCode
	if gp := a.goPanic(); gp != nil {
		gp.Detail = strings.TrimSpace(gp.Detail + fmt.Sprintf(" The process exited with status %d.", code))
		a.add(*gp)
		return
	}
	f := report.Finding{ID: "exit", Kind: "fault", Basis: report.Observed,
		Title: fmt.Sprintf("Exited with status %d", code)}
	if fr := a.firstUserFrame(); fr != nil {
		f.Detail = "exit was called from " + frameText(fr) + "."
	}
	if msg := a.lastOutput(2, 1024); msg != "" {
		f.Detail = strings.TrimSpace(f.Detail + " Last output on stderr: " + strconv.Quote(lastLines(msg, 2)))
		f.Events = a.outputEvents(2)
	}
	a.add(f)
}

// ------------------------------------------------------------------ causes

// fdChains explains EBADF failures: where the bad descriptor came from.
func (a *analyzer) fdChains() {
	for i := range a.r.Events {
		e := &a.r.Events[i]
		if e.Errno != "EBADF" || a.used[i] {
			continue
		}
		fd := fdArg(e)
		if fd == -1 {
			// -1 is the error return of an earlier fd-producing call.
			for j := i - 1; j >= 0; j-- {
				p := &a.r.Events[j]
				if p.Errno != "" && producesFD(p.Name) && p.TID == e.TID {
					a.used[i], a.used[j] = true, true
					a.add(report.Finding{ID: "cause.unchecked-fd", Kind: "cause", Basis: report.Inferred, Score: 90 + recency(e),
						Title:  fmt.Sprintf("%s failed with %s, and its -1 was used as a file descriptor", p.Name, p.Errno),
						Detail: fmt.Sprintf("%s returned -1 (%s) %s, and the program passed that -1 to %s, which failed with EBADF: the first failure was never checked.", p.Text, p.Errno, ago(p), e.Name),
						Events: []int{j, i}})
					break
				}
			}
			continue
		}
		for j := i - 1; j >= 0; j-- {
			p := &a.r.Events[j]
			if p.Name == "close" && fdArg(p) == fd && p.Errno == "" {
				a.used[i], a.used[j] = true, true
				title := fmt.Sprintf("fd %d was used after it was closed", fd)
				d := fmt.Sprintf("Thread %d closed fd %d %s; thread %d then called %s on it %s and got EBADF.", p.TID, fd, ago(p), e.TID, e.Name, ago(e))
				if p.TID != e.TID {
					title = fmt.Sprintf("fd %d was closed by another thread while still in use", fd)
					d += " The close happened on a different thread: a lifetime race between threads sharing the descriptor."
				}
				a.add(report.Finding{ID: "cause.use-after-close", Kind: "cause", Basis: report.Inferred, Score: 88 + recency(e),
					Title: title, Detail: d, Events: []int{j, i}})
				break
			}
			if p.Errno == "" && producesFD(p.Name) && p.Ret != nil && int(*p.Ret) == fd {
				break // the fd was (re)opened after any close: not a use-after-close
			}
		}
	}
}

// memoryChains ties a faulting address to munmap/mprotect calls in the history.
func (a *analyzer) memoryChains() {
	t := a.r.Trigger
	if t.Signal != "SIGSEGV" && t.Signal != "SIGBUS" || t.Addr == nil {
		return
	}
	addr := uint64(*t.Addr)
	for i := len(a.r.Events) - 1; i >= 0; i-- {
		e := &a.r.Events[i]
		if e.Errno != "" || len(e.Raw) < 2 || (e.Name != "munmap" && e.Name != "mprotect" && e.Name != "mremap") {
			continue
		}
		lo, n := uint64(e.Raw[0]), uint64(e.Raw[1])
		if addr < lo || addr >= lo+n {
			continue
		}
		a.used[i] = true
		switch e.Name {
		case "munmap", "mremap":
			a.add(report.Finding{ID: "cause.use-after-unmap", Kind: "cause", Basis: report.Inferred, Score: 95,
				Title:  "The faulting address was unmapped earlier",
				Detail: fmt.Sprintf("%s %s released the range containing %#x (thread %d). A pointer into that memory was used afterwards: use after free of a large allocation, or a stale mmap pointer.", e.Text, ago(e), addr, e.TID),
				Events: []int{i}})
		case "mprotect":
			a.add(report.Finding{ID: "cause.mprotect", Kind: "cause", Basis: report.Inferred, Score: 80,
				Title:  "The faulting address had its protection changed earlier",
				Detail: fmt.Sprintf("%s %s set the protection of the range containing %#x to %s.", e.Text, ago(e), addr, argAt(e, 2)),
				Events: []int{i}})
		}
		return
	}
}

// signalsBefore reports non-fatal signals received shortly before the end.
func (a *analyzer) signalsBefore() {
	for i := range a.r.Events {
		e := &a.r.Events[i]
		if e.Kind != "signal" {
			continue
		}
		// The delivery of the triggering signal itself is not context.
		if e.TID == a.r.Trigger.TID && e.T > -10_000_000 && a.r.Trigger.SigNo != 0 &&
			len(e.Raw) > 0 && int(e.Raw[0]) == a.r.Trigger.SigNo {
			continue
		}
		if strings.Contains(e.Text, "SIGCHLD") || strings.Contains(e.Text, "SIGWINCH") || strings.Contains(e.Text, "SIGURG") {
			continue
		}
		a.used[i] = true
		a.add(report.Finding{ID: "context.signal", Kind: "context", Basis: report.Observed, Score: recency(e),
			Title:  "Received " + strings.Trim(strings.Fields(e.Text)[1], "{") + " " + ago(e),
			Detail: e.Text + fmt.Sprintf(" on thread %d.", e.TID), Events: []int{i}})
	}
}

// children reports child processes that failed.
func (a *analyzer) children() {
	for i := range a.r.Events {
		e := &a.r.Events[i]
		if (e.Name == "wait4" || e.Name == "waitid") && e.Errno == "" && len(e.Args) > 1 && strings.Contains(e.Args[1], "WIFSIGNALED") {
			a.used[i] = true
			a.add(report.Finding{ID: "context.child", Kind: "context", Basis: report.Observed, Score: 50,
				Title: fmt.Sprintf("Child process %d was killed by a signal", ret(e)), Detail: e.Text, Events: []int{i}})
		}
		if e.Name == "execve" && e.Errno != "" {
			a.used[i] = true
			a.add(report.Finding{ID: "cause.exec", Kind: "cause", Basis: report.Observed, Score: 60 + recency(e),
				Title: fmt.Sprintf("Failed to execute %s (%s)", argAt(e, 0), e.Errno), Detail: e.Text + " " + ago(e) + ".", Events: []int{i}})
		}
	}
}

// suspects lists failed syscalls that are not obviously benign, newest and
// closest to the faulting thread first.
func (a *analyzer) suspects() {
	type cand struct{ i, score int }
	var cs []cand
	for i := range a.r.Events {
		e := &a.r.Events[i]
		if e.Errno == "" || a.used[i] {
			continue
		}
		s := suspicion(e)
		if s < 20 || a.probeBurst(i) { // optional probes are never a cause on their own
			continue
		}
		// A failure the thread made many calls after is less likely to be
		// the one that ended it, unless it is a resource failure.
		if after := a.callsAfter(i); after > 64 && s < 60 {
			continue
		} else if after < 8 {
			s += 8
		}
		if e.TID == a.r.Trigger.TID {
			s += 10
		}
		cs = append(cs, cand{i, s + recency(e)})
	}
	sort.SliceStable(cs, func(i, j int) bool { return cs[i].score > cs[j].score })
	nullFault := len(a.out) > 0 && a.out[0].ID == "segv.null"
	recent := a.recentCalls(a.r.Trigger.TID, 6)
	for n, c := range cs {
		if n == 4 {
			break
		}
		e := &a.r.Events[c.i]
		title := e.Name
		if p := pathArg(e); p != "" {
			title += "(" + p + ")"
		}
		d := fmt.Sprintf("%s, %s on thread %d.", e.Text, ago(e), e.TID)
		switch {
		case nullFault && recent[c.i] && producesPointer(e.Name):
			d += " It is among the last calls the crashing thread made before dereferencing NULL. Library wrappers turn this failure into a NULL return (fopen, opendir, mmap-backed allocators...), so an unchecked NULL from it is a prime suspect."
			c.score += 15
		case e.TID == a.r.Trigger.TID:
			d += " A failure on the same thread shortly before the end is a common root cause when its error path is wrong."
		}
		a.add(report.Finding{ID: "cause.failed-call", Kind: "cause", Basis: report.Inferred, Score: c.score,
			Title:  fmt.Sprintf("%s failed with %s %s", title, e.Errno, ago(e)),
			Detail: d, Events: []int{c.i}})
	}
}

// blocked describes threads stuck in syscalls: from the recorded in-flight
// call when there is history (with its duration), else from the registers.
func (a *analyzer) blocked() {
	for _, t := range a.r.Threads {
		if t.Trigger && a.r.Trigger.Kind != "hang" {
			continue
		}
		switch {
		case t.InFlight >= 0 && t.InFlight < len(a.r.Events):
			e := &a.r.Events[t.InFlight]
			a.add(report.Finding{ID: "context.blocked", Kind: "context", Basis: report.Observed, Score: int(-e.T / 1_000_000),
				Title:  fmt.Sprintf("Thread %d (%s) has been blocked in %s for %s", t.TID, t.Name, e.Name, dur(-e.T)),
				Detail: e.Text + " " + a.threadWhere(&t), Events: []int{t.InFlight}})
		case t.Blocked != nil:
			a.add(report.Finding{ID: "context.blocked", Kind: "context", Basis: report.Observed,
				Title:  fmt.Sprintf("Thread %d (%s) is blocked in %s", t.TID, t.Name, t.Blocked.Syscall),
				Detail: a.threadWhere(&t)})
		}
	}
}

// threadWhere says, in a sentence, where a thread is in the program.
func (a *analyzer) threadWhere(t *report.Thread) string {
	for i := range t.Frames {
		if f := &t.Frames[i]; f.User && !runtimeFrame(f.Func) {
			return "It is in " + frameText(f) + "."
		}
	}
	for i := range t.Frames {
		if f := &t.Frames[i]; f.Func != "" {
			return "It is in " + frameText(f) + "."
		}
	}
	return ""
}

// hang explains a snapshot of a live process: lock cycles first, then who
// waits for whom, then threads that are running rather than waiting.
func (a *analyzer) hang() {
	byTID := map[int]*report.Thread{}
	waits := map[int]int{}
	for i := range a.r.Threads {
		t := &a.r.Threads[i]
		byTID[t.TID] = t
		if t.Blocked != nil && t.Blocked.Owner != 0 && t.Blocked.Owner != t.TID {
			waits[t.TID] = t.Blocked.Owner
		}
	}
	desc := func(tid int) string {
		t := byTID[tid]
		s := fmt.Sprintf("thread %d", tid)
		if t != nil && t.Name != "" {
			s += " (" + t.Name + ")"
		}
		if t != nil {
			if w := a.threadWhere(t); w != "" {
				s += ", in " + strings.TrimSuffix(strings.TrimPrefix(w, "It is in "), ".")
			}
		}
		return s
	}
	tids := make([]int, 0, len(waits))
	for tid := range waits {
		tids = append(tids, tid)
	}
	sort.Ints(tids)
	inCycle := map[int]bool{}
	for _, start := range tids {
		if inCycle[start] {
			continue
		}
		pos := map[int]int{}
		var path []int
		for cur := start; ; {
			if i, ok := pos[cur]; ok {
				cycle := path[i:]
				var parts []string
				for k, tid := range cycle {
					inCycle[tid] = true
					next := cycle[(k+1)%len(cycle)]
					f := byTID[tid].Blocked.Futex
					parts = append(parts, fmt.Sprintf("%s waits for the lock at %s, held by thread %d", desc(tid), f, next))
				}
				a.add(report.Finding{ID: "hang.deadlock", Kind: "fault", Basis: report.Inferred, Score: 100,
					Title:  fmt.Sprintf("Deadlock: %d threads each wait for a lock another one holds", len(cycle)),
					Detail: strings.Join(parts, "; ") + ". The owners were read from the locks themselves (glibc mutexes record their owner's TID), so the cycle is real; a consistent lock order breaks it."})
				break
			}
			owner, ok := waits[cur]
			if !ok {
				break
			}
			pos[cur] = len(path)
			path = append(path, cur)
			cur = owner
		}
	}
	for _, tid := range tids {
		if inCycle[tid] {
			continue
		}
		owner := waits[tid]
		state := "running"
		if o := byTID[owner]; o != nil && o.Blocked != nil {
			state = "itself blocked in " + o.Blocked.Syscall
		}
		a.add(report.Finding{ID: "hang.lockwait", Kind: "cause", Basis: report.Inferred, Score: 50,
			Title:  fmt.Sprintf("Thread %d waits for a lock held by thread %d", tid, owner),
			Detail: fmt.Sprintf("%s waits on the futex at %s; the lock's owner field names %s, which is %s.", desc(tid), byTID[tid].Blocked.Futex, desc(owner), state)})
	}
	running, blocked := 0, 0
	for _, t := range a.r.Threads {
		if t.Blocked != nil {
			blocked++
		} else if t.Registers != nil {
			running++
			a.add(report.Finding{ID: "hang.running", Kind: "context", Basis: report.Observed, Score: 40,
				Title:  fmt.Sprintf("Thread %d (%s) was running, not waiting", t.TID, t.Name),
				Detail: a.threadWhere(&t) + " A thread that is running in a hung process is spinning: a busy loop, or a retry that never succeeds."})
		}
	}
	title := "Snapshot of the running process"
	if a.r.Trigger.Code == "timeout" {
		title = "Still running at the timeout"
	}
	if len(inCycle) == 0 {
		a.add(report.Finding{ID: "hang", Kind: "fault", Basis: report.Observed, Score: 10,
			Title: title, Detail: fmt.Sprintf("%d thread(s): %d blocked in a syscall, %d running.", len(a.r.Threads), blocked, running)})
	}
}

// ------------------------------------------------------------------ helpers

// probeBurst reports whether a failed lookup is part of a search: the same
// thread's neighbouring syscall is also a failed lookup (an interpreter
// looking for its config in several places, the loader walking its path).
func (a *analyzer) probeBurst(i int) bool {
	if !isLookup(a.r.Events[i].Name) {
		return false
	}
	tid := a.r.Events[i].TID
	for _, dir := range []int{-1, 1} {
		for j := i + dir; j >= 0 && j < len(a.r.Events); j += dir {
			e := &a.r.Events[j]
			if e.TID != tid || e.Kind != "syscall" {
				continue
			}
			if isLookup(e.Name) && e.Errno != "" {
				return true
			}
			break
		}
	}
	return false
}

func isLookup(name string) bool {
	switch name {
	case "open", "openat", "openat2", "stat", "lstat", "newfstatat", "statx", "access", "faccessat",
		"faccessat2", "readlink", "readlinkat", "execve", "execveat":
		return true
	}
	return false
}

// callsAfter counts the syscalls the same thread made after event i.
func (a *analyzer) callsAfter(i int) int {
	n := 0
	for j := i + 1; j < len(a.r.Events); j++ {
		if a.r.Events[j].TID == a.r.Events[i].TID && a.r.Events[j].Kind == "syscall" {
			n++
		}
	}
	return n
}

// recentCalls returns the indices of a thread's last n syscalls.
func (a *analyzer) recentCalls(tid, n int) map[int]bool {
	out := map[int]bool{}
	for i := len(a.r.Events) - 1; i >= 0 && len(out) < n; i-- {
		if e := &a.r.Events[i]; e.TID == tid && e.Kind == "syscall" {
			out[i] = true
		}
	}
	return out
}

func producesPointer(name string) bool {
	switch name {
	case "open", "openat", "openat2", "socket", "mmap", "brk", "mremap", "read", "pread64", "getdents64", "connect":
		return true
	}
	return false
}

// pathArg returns the first string argument of a syscall, if any.
func pathArg(e *report.Event) string {
	n := sys.Number(e.Name)
	if n < 0 {
		return ""
	}
	s := sys.Lookup(n)
	for i, k := range s.Args {
		if (k == sys.APath || k == sys.AStr) && i < len(e.Args) && strings.HasPrefix(e.Args[i], "\"") {
			return e.Args[i]
		}
	}
	return ""
}

// suspicion scores how likely a failed call is to matter. Benign probes
// (the dynamic loader searching paths, isatty checks, non-blocking I/O)
// score zero.
func suspicion(e *report.Event) int {
	switch e.Errno {
	case "EAGAIN", "EINTR", "EINPROGRESS", "ERESTARTSYS", "ERESTARTNOINTR", "ERESTARTNOHAND",
		"ERESTART_RESTARTBLOCK", "ECHILD", "ENOTTY", "ETIMEDOUT":
		return 0
	}
	path := ""
	if len(e.Args) > 1 {
		path = e.Args[1]
	}
	if len(e.Args) > 0 && (e.Name == "open" || e.Name == "access" || e.Name == "stat" || e.Name == "readlink" || e.Name == "execve") {
		path = e.Args[0]
	}
	for _, probe := range []string{"/dev/tty", "/etc/ld.so", "glibc-hwcaps", "/lib64/", "/usr/lib", "/lib/", "/tls/", "/haswell/", "/x86_64/", "/proc/sys/", "locale", "/usr/share/zoneinfo", "gconv"} {
		if strings.Contains(path, probe) {
			return 0
		}
	}
	switch e.Name {
	case "access", "faccessat", "faccessat2", "stat", "lstat", "newfstatat", "statx", "readlink", "readlinkat", "ioctl", "prctl", "sched_setaffinity", "rt_sigaction", "getxattr", "lgetxattr", "fgetxattr", "setsockopt", "getsockopt", "capget", "setpriority", "sched_setscheduler", "mlock", "mlockall":
		return 5
	case "open", "openat", "openat2", "socket", "connect", "bind", "listen", "accept", "accept4", "execve", "mmap", "brk", "mremap", "write", "writev", "pwrite64", "sendto", "sendmsg", "read", "pread64", "readv", "recvfrom", "recvmsg", "fork", "clone", "clone3", "pipe", "pipe2", "dup2", "dup3", "chdir", "mkdir", "rename", "unlink", "unlinkat", "ftruncate", "fsync":
		s := 40
		if e.Errno == "ENOMEM" || e.Errno == "ENOSPC" || e.Errno == "EDQUOT" || e.Errno == "EMFILE" || e.Errno == "ENFILE" {
			s += 20
		}
		return s
	}
	return 20
}

func recency(e *report.Event) int {
	ms := -e.T / 1_000_000
	switch {
	case ms < 10:
		return 10
	case ms < 100:
		return 6
	case ms < 1000:
		return 3
	}
	return 0
}

func producesFD(name string) bool {
	switch name {
	case "open", "openat", "openat2", "creat", "socket", "accept", "accept4", "dup", "dup2", "dup3",
		"epoll_create", "epoll_create1", "eventfd", "eventfd2", "memfd_create", "timerfd_create",
		"signalfd4", "inotify_init1", "pidfd_open", "fcntl":
		return true
	}
	return false
}

func fdArg(e *report.Event) int {
	if len(e.Raw) == 0 {
		return -2
	}
	return int(int32(e.Raw[0]))
}

func argAt(e *report.Event, i int) string {
	if i < len(e.Args) {
		return e.Args[i]
	}
	return "?"
}

func ret(e *report.Event) int64 {
	if e.Ret == nil {
		return 0
	}
	return *e.Ret
}

func ago(e *report.Event) string { return dur(-e.T) + " before the end" }

func dur(ns int64) string {
	switch {
	case ns < 0:
		return "0s"
	case ns < 1000:
		return fmt.Sprintf("%dns", ns)
	case ns < 1_000_000:
		return fmt.Sprintf("%.1fµs", float64(ns)/1e3)
	case ns < 1_000_000_000:
		return fmt.Sprintf("%.1fms", float64(ns)/1e6)
	}
	return fmt.Sprintf("%.2fs", float64(ns)/1e9)
}

// Dur formats a nanosecond duration compactly.
func Dur(ns int64) string { return dur(ns) }

func (a *analyzer) triggerEvents() []int {
	for i := len(a.r.Events) - 1; i >= 0; i-- {
		e := &a.r.Events[i]
		if e.Kind == "signal" && e.TID == a.r.Trigger.TID && len(e.Raw) > 0 && int(e.Raw[0]) == a.r.Trigger.SigNo {
			return []int{i}
		}
	}
	return nil
}

func (a *analyzer) findMap(addr uint64) *report.Mapping {
	for i := range a.r.Maps {
		m := &a.r.Maps[i]
		if addr >= uint64(m.Start) && addr < uint64(m.End) {
			return m
		}
	}
	return nil
}

func mapDesc(m *report.Mapping) string {
	if m.Path == "" {
		return "an anonymous mapping"
	}
	if strings.HasPrefix(m.Path, "[") {
		return "the " + m.Path + " mapping"
	}
	return "a mapping of " + m.Path
}

func (a *analyzer) fdTarget(fd int) string {
	for _, f := range a.r.FDs {
		if f.Num == fd {
			return " (" + f.Target + ")"
		}
	}
	return ""
}

func (a *analyzer) firstUserFrame() *report.Frame {
	if a.th == nil {
		return nil
	}
	for i := range a.th.Frames {
		if f := &a.th.Frames[i]; f.User && !runtimeFrame(f.Func) {
			return f
		}
	}
	return nil
}

// runtimeFrame reports functions of a statically linked language runtime
// (Go's, or the C start-up code), which are in the program's own binary but
// are not where its bugs are.
func runtimeFrame(fn string) bool {
	for _, p := range []string{"runtime.", "runtime/", "_rt0_", "_start", "internal/", "syscall."} {
		if strings.HasPrefix(fn, p) {
			return true
		}
	}
	return false
}

func (a *analyzer) inSystemLib() bool {
	return a.th != nil && len(a.th.Frames) > 0 && !a.th.Frames[0].User
}

// blameCall points at the call into the library that crashed: from the
// program if a frame belongs to it, else from the first other module (an
// interpreter's extension, say).
func (a *analyzer) blameCall() string {
	lib := a.th.Frames[0]
	u := a.firstUserFrame()
	if u == nil {
		for i := range a.th.Frames {
			if f := &a.th.Frames[i]; f.Module != lib.Module && f.Func != "" {
				u = f
				break
			}
		}
	}
	if u == nil {
		return ""
	}
	name := lib.Func
	if name == "" {
		name = "code"
	}
	return fmt.Sprintf(" The crash is inside %s (%s), called from %s (%s): the bad pointer was most likely passed in by that call.",
		name, shortFile(lib.Module), frameText(u), shortFile(u.Module))
}

// frameAfter returns the first frame below (called from) a frame whose
// function contains name.
func (a *analyzer) frameAfter(name string) *report.Frame {
	if a.th == nil {
		return nil
	}
	for i, f := range a.th.Frames {
		if strings.Contains(f.Func, name) {
			for j := i + 1; j < len(a.th.Frames); j++ {
				if a.th.Frames[j].Func != "" {
					return &a.th.Frames[j]
				}
			}
		}
	}
	return nil
}

func frameText(f *report.Frame) string {
	name := f.Func
	if name == "" {
		name = f.PC.String()
	}
	if f.File != "" {
		return fmt.Sprintf("%s (%s:%d)", name, shortFile(f.File), f.Line)
	}
	return name
}

func shortFile(p string) string {
	if i := strings.LastIndexByte(p, '/'); i >= 0 {
		return p[i+1:]
	}
	return p
}

func (a *analyzer) lastCallOf(tid int) string {
	for i := len(a.r.Events) - 1; i >= 0; i-- {
		e := &a.r.Events[i]
		if e.TID == tid && e.Kind == "syscall" {
			return " Its last recorded syscall: " + e.Text + "."
		}
	}
	return ""
}

// lastOutput returns roughly the last max bytes written to fd. Writers like
// libstdc++'s terminate handler emit one message in several writes.
func (a *analyzer) lastOutput(fd, max int) string {
	var parts []string
	n := 0
	for i := len(a.r.Output) - 1; i >= 0 && n < max; i-- {
		if a.r.Output[i].FD == fd {
			parts = append([]string{a.r.Output[i].Text}, parts...)
			n += len(a.r.Output[i].Text)
		}
	}
	return strings.Join(parts, "")
}

// lastLines returns the last n non-empty lines of s.
func lastLines(s string, n int) string {
	var keep []string
	lines := strings.Split(s, "\n")
	for i := len(lines) - 1; i >= 0 && len(keep) < n; i-- {
		if l := strings.TrimSpace(lines[i]); l != "" {
			keep = append([]string{l}, keep...)
		}
	}
	return strings.Join(keep, " / ")
}

func (a *analyzer) outputEvents(fd int) []int {
	var out []int
	for i := len(a.r.Events) - 1; i >= 0 && len(out) < 3; i-- {
		e := &a.r.Events[i]
		if sys.Number(e.Name) >= 0 && sys.Lookup(sys.Number(e.Name)).Msg && fdArg(e) == fd && e.Errno == "" {
			out = append([]int{i}, out...)
		}
	}
	return out
}

func firstLine(s string, keys ...string) string {
	for _, l := range strings.Split(s, "\n") {
		for _, k := range keys {
			if strings.Contains(l, k) {
				return l
			}
		}
	}
	return ""
}
