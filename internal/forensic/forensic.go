// Package forensic turns a frozen process into a report: it unwinds every
// thread while the process is still stopped, then symbolizes, converts the
// recorded history, and runs the analyzer.
package forensic

import (
	"encoding/binary"
	"fmt"
	"path/filepath"
	"strings"

	"golang.org/x/arch/x86/x86asm"
	"golang.org/x/sys/unix"

	"github.com/zxan/faultline/internal/analyze"
	"github.com/zxan/faultline/internal/event"
	"github.com/zxan/faultline/internal/proc"
	"github.com/zxan/faultline/internal/ptrace"
	"github.com/zxan/faultline/internal/report"
	"github.com/zxan/faultline/internal/symbol"
	"github.com/zxan/faultline/internal/sys"
	"github.com/zxan/faultline/internal/unwind"
)

// MaxFrames bounds each thread's unwound stack.
const MaxFrames = 128

// Session builds reports for one faultline run.
type Session struct {
	Cache    *symbol.Cache
	Recorder report.Recorder
	frozen   map[*ptrace.Snapshot]*capture
}

// capture is what must be read while the process is stopped.
type capture struct {
	stacks  map[int][]unwind.Frame
	blocked map[int]*report.Blocked
	code    []byte
	operand []byte
	vdso    *symbol.File
}

// NewSession returns a session with an empty symbol cache.
func NewSession(rec report.Recorder) *Session {
	return &Session{Cache: symbol.NewCache(), Recorder: rec, frozen: map[*ptrace.Snapshot]*capture{}}
}

// Frozen is a ptrace.Config.Frozen callback.
func (s *Session) Frozen(snap *ptrace.Snapshot) {
	c := &capture{stacks: map[int][]unwind.Frame{}, blocked: map[int]*report.Blocked{}}
	for i := range snap.Maps {
		if m := &snap.Maps[i]; m.Path == "[vdso]" {
			b := make([]byte, m.End-m.Start)
			if n, _ := snap.Mem.ReadAt(b, int64(m.Start)); n == len(b) {
				c.vdso, _ = symbol.OpenBytes("[vdso]", b)
			}
		}
	}
	uw := s.unwinder(snap.Maps, snap.Mem, c.vdso)
	tids := map[int]bool{}
	for _, t := range snap.Threads {
		tids[t.TID] = true
	}
	for _, t := range snap.Threads {
		if !t.RegsOK {
			continue
		}
		// A crashing or exiting thread is not "in" a syscall in any useful
		// sense; in a hang snapshot every thread's wait matters.
		if b := blockedIn(&t.Regs, snap.Mem, tids); b != nil && (!t.Trigger || snap.Reason == ptrace.Hang) {
			c.blocked[t.TID] = b
		}
		c.stacks[t.TID] = uw.Unwind(Regs(&t.Regs), MaxFrames)
		if t.Trigger {
			c.code = make([]byte, 16)
			n, _ := snap.Mem.ReadAt(c.code, int64(t.Regs.Rip))
			c.code = c.code[:max(0, min(n, len(c.code)))]
			c.operand = readOperand(c.code, &t.Regs, snap.Mem)
		}
	}
	s.frozen[snap] = c
}

func (s *Session) unwinder(maps proc.Maps, mem unwind.Memory, vdso *symbol.File) *unwind.Unwinder {
	return &unwind.Unwinder{Maps: maps, Mem: mem, File: func(m *proc.Mapping) *symbol.File { return s.file(m, vdso) }}
}

func (s *Session) file(m *proc.Mapping, vdso *symbol.File) *symbol.File {
	if m.Path == "[vdso]" {
		return vdso
	}
	if !m.File() {
		return nil
	}
	f, err := s.Cache.Open(strings.TrimSuffix(m.Path, " (deleted)"))
	if err != nil {
		return nil
	}
	return f
}

// blockedIn reads which syscall a frozen thread is in from its registers,
// and for a futex wait, which thread holds the lock: a PI futex stores its
// owner's TID in the futex word, a glibc mutex 8 bytes after it. A candidate
// owner is believed only if it is a thread of this process.
func blockedIn(g *unix.PtraceRegs, mem proc.Reader, tids map[int]bool) *report.Blocked {
	nr := int64(g.Orig_rax)
	if nr < 0 || nr >= int64(sys.Max) {
		return nil
	}
	b := &report.Blocked{Syscall: sys.Name(int(nr))}
	op := g.Rsi & 0x7f
	if nr == unix.SYS_FUTEX && (op == 0 || op == 9 || op == 6 || op == 13) && mem != nil {
		f := report.Hex(g.Rdi)
		b.Futex = &f
		var w [12]byte
		if n, _ := mem.ReadAt(w[:], int64(g.Rdi)); n == len(w) {
			word := int(binary.LittleEndian.Uint32(w[:]) & 0x3fffffff)
			owner := int(int32(binary.LittleEndian.Uint32(w[8:])))
			switch {
			case (op == 6 || op == 13) && tids[word]:
				b.Owner = word
			case tids[owner]:
				b.Owner = owner
			}
		}
	}
	return b
}

// readOperand reads the memory the faulting instruction refers to, when that
// memory is readable (it is not, for the fault address itself).
func readOperand(code []byte, g *unix.PtraceRegs, mem unwind.Memory) []byte {
	in, err := x86asm.Decode(code, 64)
	if err != nil {
		return nil
	}
	regs := regMap(g)
	for _, arg := range in.Args {
		m, ok := arg.(x86asm.Mem)
		if !ok {
			continue
		}
		ea := uint64(m.Disp)
		if m.Base == x86asm.RIP {
			ea += g.Rip + uint64(in.Len)
		} else if m.Base != 0 {
			ea += uint64(regs[regName64(m.Base)])
		}
		if m.Index != 0 {
			ea += uint64(regs[regName64(m.Index)]) * uint64(m.Scale)
		}
		b := make([]byte, 8)
		if n, _ := mem.ReadAt(b, int64(ea)); n == 8 {
			return b
		}
		return nil
	}
	return nil
}

func regName64(r x86asm.Reg) string {
	if r >= x86asm.EAX && r <= x86asm.R15L {
		// 32-bit forms used as address registers (addr32 prefix) map to the full register.
		r = r - x86asm.EAX + x86asm.RAX
	}
	return strings.ToLower(r.String())
}

// Regs converts ptrace registers to DWARF numbering.
func Regs(g *unix.PtraceRegs) unwind.Regs {
	var r unwind.Regs
	for i, v := range []uint64{g.Rax, g.Rdx, g.Rcx, g.Rbx, g.Rsi, g.Rdi, g.Rbp, g.Rsp,
		g.R8, g.R9, g.R10, g.R11, g.R12, g.R13, g.R14, g.R15, g.Rip} {
		r.Set(i, v)
	}
	return r
}

func regMap(g *unix.PtraceRegs) map[string]report.Hex {
	return map[string]report.Hex{
		"rip": report.Hex(g.Rip), "rsp": report.Hex(g.Rsp), "rbp": report.Hex(g.Rbp),
		"rax": report.Hex(g.Rax), "rbx": report.Hex(g.Rbx), "rcx": report.Hex(g.Rcx),
		"rdx": report.Hex(g.Rdx), "rsi": report.Hex(g.Rsi), "rdi": report.Hex(g.Rdi),
		"r8": report.Hex(g.R8), "r9": report.Hex(g.R9), "r10": report.Hex(g.R10),
		"r11": report.Hex(g.R11), "r12": report.Hex(g.R12), "r13": report.Hex(g.R13),
		"r14": report.Hex(g.R14), "r15": report.Hex(g.R15), "eflags": report.Hex(g.Eflags),
		"fs_base": report.Hex(g.Fs_base),
	}
}

// Report builds the report for a snapshot.
func (s *Session) Report(snap *ptrace.Snapshot) *report.Report {
	c := s.frozen[snap]
	if c == nil {
		c = &capture{}
	}
	r := &report.Report{Schema: report.Schema, Tool: "faultline", Recorder: s.Recorder}
	r.Trigger = trigger(snap)
	r.Process = report.Process{Pid: snap.Pid, Exe: snap.Exe, Argv: snap.Argv, Cwd: snap.Cwd, UID: snap.Status.UID}
	if snap.Exe != "" {
		if f, err := s.Cache.Open(snap.Exe); err == nil {
			r.Process.BuildID = f.BuildID
		}
	}

	ResolvePaths(snap.Events)
	r.Events = make([]report.Event, len(snap.Events))
	for i := range snap.Events {
		r.Events[i] = convert(&snap.Events[i], snap.Mono)
	}
	if n := len(snap.Events); n > 0 {
		r.Recorder.WindowNs = int64(snap.Mono - snap.Events[0].TS)
	}
	r.Output = output(snap.Events, snap.Mono)

	for _, t := range snap.Threads {
		th := report.Thread{TID: t.TID, Name: t.Comm, State: t.State, Trigger: t.Trigger, InFlight: -1}
		if t.RegsOK {
			th.Registers = regMap(&t.Regs)
		}
		th.Frames = s.symbolize(c.stacks[t.TID], snap.Maps, snap.Exe, c.vdso)
		th.Blocked = c.blocked[t.TID]
		for i := len(r.Events) - 1; i >= 0; i-- {
			if r.Events[i].TID == t.TID {
				if r.Events[i].InFlight {
					th.InFlight = i
				}
				break
			}
		}
		r.Threads = append(r.Threads, th)
	}
	for _, fd := range snap.FDs {
		r.FDs = append(r.FDs, report.FD{Num: fd.Num, Target: fd.Target})
	}
	for _, m := range snap.Maps {
		r.Maps = append(r.Maps, report.Mapping{Start: report.Hex(m.Start), End: report.Hex(m.End), Perms: m.Perms, Path: m.Path})
	}

	if len(c.code) > 0 {
		if in, err := x86asm.Decode(c.code, 64); err == nil {
			r.Trigger.Instruction = x86asm.IntelSyntax(in, uint64(snap.Threads[0].Regs.Rip), nil)
		}
	}
	r.Findings = analyze.Run(r, analyze.Context{Code: c.code, Operand: c.operand, Section: func(addr uint64) string {
		m := snap.Maps.Find(addr)
		if m == nil {
			return ""
		}
		f := s.file(m, c.vdso)
		if f == nil {
			return ""
		}
		v, ok := f.Vaddr(addr - m.Start + m.Offset)
		if !ok {
			return ""
		}
		return f.SectionName(v)
	}})
	return r
}

func trigger(snap *ptrace.Snapshot) report.Trigger {
	t := report.Trigger{TID: snap.TID, Time: snap.Wall}
	switch snap.Reason {
	case ptrace.Crash:
		si := snap.Signal
		t.Kind, t.SigNo = "signal", int(si.Signo)
		t.Signal = sys.SignalName(t.SigNo)
		t.CodeNum = si.Code
		t.Code = sys.CodeName(t.SigNo, si.Code)
		if sys.Synchronous(t.SigNo) && !sys.FromUser(si.Code) {
			a := report.Hex(si.Addr())
			t.Addr = &a
		}
		if sys.FromUser(si.Code) {
			t.Sender = &report.Sender{Pid: int(si.Pid()), UID: int(si.UID()), Comm: proc.Comm(int(si.Pid()), int(si.Pid()))}
		}
	case ptrace.Exit:
		ws := unix.WaitStatus(snap.ExitCode)
		code := ws.ExitStatus()
		t.Kind, t.ExitCode = "exit", &code
	case ptrace.Killed:
		ws := unix.WaitStatus(snap.ExitCode)
		t.Kind, t.SigNo = "killed", int(ws.Signal())
		t.Signal = sys.SignalName(t.SigNo)
	case ptrace.Hang:
		t.Kind, t.Code = "hang", snap.Note
	}
	return t
}

// payloadLimit bounds how much of a captured payload appears in event text.
const payloadLimit = 96

func convert(e *event.Event, mono uint64) report.Event {
	out := report.Event{T: int64(e.TS) - int64(mono), TID: int(e.TID), Kind: e.Kind.String(), Name: e.Name(),
		InFlight: e.Flags&event.FInflight != 0}
	if e.Count > 1 {
		out.Count = int(e.Count)
	}
	if e.TSEnd > e.TS {
		out.DurNs = e.TSEnd - e.TS
	}
	short := *e
	for i := range short.Cap {
		if len(short.Cap[i]) > payloadLimit {
			short.Cap[i] = short.Cap[i][:payloadLimit]
			short.Flags |= event.FTrunc0 << i
		}
	}
	out.Text = short.Call()
	if e.Kind == event.Syscall {
		out.Nr = int(e.Nr)
		out.Args = short.FormatArgs()
		n := len(e.Spec().Args)
		out.Raw = make([]report.Hex, n)
		for i := 0; i < n; i++ {
			out.Raw[i] = report.Hex(e.Args[i])
		}
		if !out.InFlight {
			r := e.Ret
			out.Ret = &r
			out.Result = sys.FormatRet(e.Spec(), e.Ret)
			out.Errno = e.Errno()
		}
	} else {
		out.Raw = []report.Hex{report.Hex(e.Args[0]), report.Hex(e.Args[1]), report.Hex(e.Args[2])}
	}
	return out
}

// output reconstructs what the process printed from captured writes to
// stdout and stderr, keeping the last few KiB of each.
func output(evs []event.Event, mono uint64) []report.Output {
	var out []report.Output
	total := map[int]int{}
	for i := len(evs) - 1; i >= 0; i-- {
		e := &evs[i]
		if e.Kind != event.Syscall || !e.Spec().Msg || e.Failed() || e.Flags&event.FInflight != 0 {
			continue
		}
		fd := int(int32(e.Args[0]))
		if (fd != 1 && fd != 2) || len(e.Cap[0]) == 0 || total[fd] > 4096 {
			continue
		}
		total[fd] += len(e.Cap[0])
		out = append(out, report.Output{FD: fd, T: int64(e.TS) - int64(mono), Text: string(e.Cap[0]),
			Trunc: e.Flags&event.FTrunc0 != 0})
	}
	for i, j := 0, len(out)-1; i < j; i, j = i+1, j-1 {
		out[i], out[j] = out[j], out[i]
	}
	return out
}

func (s *Session) symbolize(frames []unwind.Frame, maps proc.Maps, exe string, vdso *symbol.File) []report.Frame {
	var out []report.Frame
	for _, fr := range frames {
		pc := fr.LookupPC()
		base := report.Frame{PC: report.Hex(fr.PC), How: fr.How.String()}
		m := maps.Find(pc)
		if m == nil {
			out = append(out, base)
			continue
		}
		base.Module = m.Path
		base.User = userCode(m.Path, exe)
		f := s.file(m, vdso)
		if f == nil {
			out = append(out, base)
			continue
		}
		v, ok := f.Vaddr(pc - m.Start + m.Offset)
		if !ok {
			out = append(out, base)
			continue
		}
		if sym, ok := f.Symbol(v); ok {
			base.Func = symbol.Demangle(sym.Name)
			base.Offset = v - sym.Addr
		}
		locs := f.Locate(v)
		for i, l := range locs {
			fr := base
			fr.File, fr.Line, fr.Inline = l.File, l.Line, l.Inline
			// DWARF knows the source function even where the symbol table
			// names a compiler clone (main.cold, f.part.0, g.isra.0).
			if l.Func != "" && l.Func != fr.Func {
				fr.Func, fr.Offset = l.Func, 0
			}
			if l.Inline || i < len(locs)-1 {
				fr.Offset = 0
			}
			out = append(out, fr)
		}
		if len(locs) == 0 {
			out = append(out, base)
		}
	}
	return out
}

// userCode reports whether a module belongs to the program rather than the
// system: the executable itself, or anything outside the system library dirs.
func userCode(path, exe string) bool {
	if path == "" || strings.HasPrefix(path, "[") {
		return false
	}
	path = strings.TrimSuffix(path, " (deleted)")
	if path == exe {
		return true
	}
	for _, d := range []string{"/usr/lib", "/lib", "/usr/libexec", "/usr/local/lib", "/nix/store", "/gnu/store", "/snap/"} {
		if strings.HasPrefix(path, d) {
			return false
		}
	}
	return true
}

// Describe names the syscall set a trace selection records.
func Describe(trace []bool) string {
	n, off := 0, []string{}
	for nr, on := range trace {
		if on {
			n++
		} else if name := sys.Name(nr); !strings.HasPrefix(name, "syscall_") {
			off = append(off, name)
		}
	}
	if len(off) == 0 {
		return "all"
	}
	if len(off) > 12 {
		return fmt.Sprintf("%d syscalls", n)
	}
	return "all except " + strings.Join(off, ", ")
}

// ModuleName is a short display name for a mapping path.
func ModuleName(p string) string {
	if strings.HasPrefix(p, "[") || p == "" {
		return p
	}
	return filepath.Base(strings.TrimSuffix(p, " (deleted)"))
}
