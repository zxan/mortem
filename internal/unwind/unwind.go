package unwind

import (
	"encoding/binary"

	"github.com/zxan/faultline/internal/proc"
	"github.com/zxan/faultline/internal/symbol"
)

// How says how a frame was recovered; later methods are less trustworthy.
type How uint8

const (
	FromRegs  How = iota // frame 0: the thread's registers
	FromCFI              // DWARF call frame information
	FromFP               // frame-pointer chain (no CFI for the callee)
	FromBadPC            // callee jumped to an invalid address; caller taken from [rsp]
)

func (h How) String() string {
	return [...]string{"regs", "cfi", "fp", "badpc"}[h]
}

// Frame is one recovered stack frame.
type Frame struct {
	PC  uint64 // instruction address (frame 0) or return address
	SP  uint64 // the frame's stack pointer
	How How
	// Signal is set on the frame interrupted by a signal: its PC is the
	// interrupted instruction, not a return address.
	Signal bool
}

// LookupPC is the address to symbolize: inside the call instruction for
// return addresses, so a call that ends a function maps to that function.
func (f Frame) LookupPC() uint64 {
	if f.How == FromRegs || f.Signal || f.PC == 0 {
		return f.PC
	}
	return f.PC - 1
}

// Regs is a register file in DWARF numbering, with a validity mask.
type Regs struct {
	R     [NumRegs]uint64
	Valid uint32
}

// Set marks register n as known.
func (r *Regs) Set(n int, v uint64) { r.R[n] = v; r.Valid |= 1 << n }

func (r *Regs) ok(n uint64) bool { return n < NumRegs && r.Valid&(1<<n) != 0 }

// Memory is a source of process memory.
type Memory interface {
	ReadAt(p []byte, off int64) (int, error)
}

// Unwinder walks stacks of one process.
type Unwinder struct {
	Maps proc.Maps
	Mem  Memory
	// File returns the parsed object backing an executable mapping, or nil.
	File   func(m *proc.Mapping) *symbol.File
	tables map[*symbol.File][2]*table
}

func (u *Unwinder) read64(addr uint64) (uint64, bool) {
	var b [8]byte
	if n, err := u.Mem.ReadAt(b[:], int64(addr)); n != 8 || (err != nil && n != 8) {
		return 0, false
	}
	return binary.LittleEndian.Uint64(b[:]), true
}

func (u *Unwinder) tablesFor(f *symbol.File) [2]*table {
	if u.tables == nil {
		u.tables = map[*symbol.File][2]*table{}
	}
	if t, ok := u.tables[f]; ok {
		return t
	}
	var t [2]*table
	if len(f.EhFrame.Data) > 0 {
		t[0] = &table{sec: f.EhFrame, eh: true}
	}
	if df := f.DebugFrameSection(); len(df.Data) > 0 {
		t[1] = &table{sec: df}
	}
	u.tables[f] = t
	return t
}

// code finds the file and file-relative address for a code address.
func (u *Unwinder) code(addr uint64) (*symbol.File, uint64, bool) {
	m := u.Maps.Find(addr)
	if m == nil || !m.Executable() || u.File == nil {
		return nil, 0, false
	}
	f := u.File(m)
	if f == nil {
		return nil, 0, false
	}
	v, ok := f.Vaddr(addr - m.Start + m.Offset)
	return f, v, ok
}

func (u *Unwinder) executable(addr uint64) bool {
	m := u.Maps.Find(addr)
	return m != nil && m.Executable()
}

// Unwind returns up to max frames starting from regs (which must include rip
// and rsp).
func (u *Unwinder) Unwind(regs Regs, max int) []Frame {
	if !regs.ok(RA) || !regs.ok(RSP) {
		return nil
	}
	frames := []Frame{{PC: regs.R[RA], SP: regs.R[RSP], How: FromRegs}}
	cur := regs
	signal := false
	for len(frames) < max {
		f := frames[len(frames)-1]
		next, how, sig, ok := u.step(&cur, f, len(frames) == 1, signal)
		if !ok {
			break
		}
		if next.R[RA] == 0 {
			break // outermost frame
		}
		// The stack only grows down; a step that does not move up the stack
		// (other than out of a signal frame) is a loop or garbage.
		if !sig && next.R[RSP] <= cur.R[RSP] {
			break
		}
		frames = append(frames, Frame{PC: next.R[RA], SP: next.R[RSP], How: how, Signal: sig})
		cur, signal = next, sig
	}
	return frames
}

func (u *Unwinder) step(cur *Regs, f Frame, first, interrupted bool) (Regs, How, bool, bool) {
	pc := f.PC
	lookup := pc
	if !first && !interrupted {
		lookup = pc - 1
	}
	if first && !u.executable(pc) {
		// Execution jumped somewhere it cannot run (NULL or corrupt function
		// pointer). The call that got us here pushed its return address.
		ra, ok := u.read64(cur.R[RSP])
		if !ok || !u.executable(ra) {
			return Regs{}, 0, false, false
		}
		next := *cur
		next.Valid &^= callerSaved
		next.Set(RA, ra)
		next.Set(RSP, cur.R[RSP]+8)
		return next, FromBadPC, false, true
	}
	if file, vaddr, ok := u.code(lookup); ok {
		for _, t := range u.tablesFor(file) {
			if t == nil {
				continue
			}
			if r, ci, ok := rowFor(t, vaddr); ok {
				// Rules that use the PC (PLT stubs) need it in module terms
				// only for range checks; registers hold runtime values.
				if next, ok := u.apply(cur, r, ci.signal); ok {
					return next, FromCFI, ci.signal, true
				}
			}
		}
	}
	// No CFI: try the frame-pointer chain.
	bp := cur.R[RBP]
	if !cur.ok(RBP) || bp < cur.R[RSP] || bp&7 != 0 {
		return Regs{}, 0, false, false
	}
	ra, ok1 := u.read64(bp + 8)
	savedBP, ok2 := u.read64(bp)
	if !ok1 || !ok2 || !u.executable(ra) {
		return Regs{}, 0, false, false
	}
	next := *cur
	next.Valid &^= callerSaved
	next.Set(RA, ra)
	next.Set(RSP, bp+16)
	next.Set(RBP, savedBP)
	return next, FromFP, false, true
}

// Registers a callee may clobber: not known in the caller's frame.
const callerSaved = 1<<RAX | 1<<RDX | 1<<RCX | 1<<RSI | 1<<RDI | 1<<R8 | 1<<R9 | 1<<R10 | 1<<R11

func (u *Unwinder) apply(cur *Regs, r *row, signal bool) (Regs, bool) {
	var cfa uint64
	if r.cfaExpr != nil {
		v, ok := u.eval(r.cfaExpr, cur)
		if !ok {
			return Regs{}, false
		}
		cfa = v
	} else {
		if !cur.ok(r.cfaReg) {
			return Regs{}, false
		}
		cfa = cur.R[r.cfaReg] + uint64(r.cfaOff)
	}
	var next Regs
	for reg := uint64(0); reg < NumRegs; reg++ {
		ru := r.regs[reg]
		switch ru.kind {
		case ruleSame:
			// Unspecified callee-saved registers keep their value; caller-
			// saved ones are unknown in the caller unless this is a signal
			// frame (whose CFI spells every register out anyway).
			if cur.ok(reg) && (signal || callerSaved&(1<<reg) == 0) && reg != RA && reg != RSP {
				next.Set(int(reg), cur.R[reg])
			}
		case ruleOffset:
			if v, ok := u.read64(cfa + uint64(ru.off)); ok {
				next.Set(int(reg), v)
			}
		case ruleValOffset:
			next.Set(int(reg), cfa+uint64(ru.off))
		case ruleReg:
			if cur.ok(ru.reg) {
				next.Set(int(reg), cur.R[ru.reg])
			}
		case ruleExpr:
			if a, ok := u.eval(ru.expr, cur, cfa); ok {
				if v, ok := u.read64(a); ok {
					next.Set(int(reg), v)
				}
			}
		case ruleValExpr:
			if v, ok := u.eval(ru.expr, cur, cfa); ok {
				next.Set(int(reg), v)
			}
		}
	}
	if r.regs[RA].kind == ruleUndef {
		next.Set(RA, 0) // outermost frame (_start, clone)
	}
	if !next.ok(RA) {
		return Regs{}, false
	}
	if !next.ok(RSP) || r.regs[RSP].kind == ruleSame {
		next.Set(RSP, cfa)
	}
	return next, true
}

// eval runs a DWARF expression (the subset CFI uses) with the given initial
// stack and returns the top of the stack.
func (u *Unwinder) eval(expr []byte, regs *Regs, initial ...uint64) (uint64, bool) {
	st := append([]uint64(nil), initial...)
	c := &cursor{b: expr}
	pop := func() uint64 {
		if len(st) == 0 {
			c.bad = true
			return 0
		}
		v := st[len(st)-1]
		st = st[:len(st)-1]
		return v
	}
	push := func(v uint64) { st = append(st, v) }
	for c.pos < len(expr) && !c.bad {
		op := c.u8()
		switch {
		case op >= 0x30 && op <= 0x4f: // lit0..lit31
			push(uint64(op - 0x30))
		case op >= 0x70 && op <= 0x8f: // breg0..breg31
			reg := uint64(op - 0x70)
			off := c.sleb()
			if !regs.ok(reg) {
				return 0, false
			}
			push(regs.R[reg] + uint64(off))
		default:
			switch op {
			case 0x92: // bregx
				reg := c.uleb()
				off := c.sleb()
				if !regs.ok(reg) {
					return 0, false
				}
				push(regs.R[reg] + uint64(off))
			case 0x08:
				push(uint64(c.u8()))
			case 0x09:
				push(uint64(int64(int8(c.u8()))))
			case 0x0a:
				push(uint64(c.u16()))
			case 0x0b:
				push(uint64(int64(int16(c.u16()))))
			case 0x0c:
				push(uint64(c.u32()))
			case 0x0d:
				push(uint64(int64(int32(c.u32()))))
			case 0x0e, 0x0f:
				push(c.u64())
			case 0x10:
				push(c.uleb())
			case 0x11:
				push(uint64(c.sleb()))
			case 0x06: // deref
				v, ok := u.read64(pop())
				if !ok {
					return 0, false
				}
				push(v)
			case 0x12: // dup
				v := pop()
				push(v)
				push(v)
			case 0x13: // drop
				pop()
			case 0x14: // over
				if len(st) < 2 {
					return 0, false
				}
				push(st[len(st)-2])
			case 0x16: // swap
				a, b := pop(), pop()
				push(a)
				push(b)
			case 0x19: // abs
				v := int64(pop())
				if v < 0 {
					v = -v
				}
				push(uint64(v))
			case 0x1a: // and
				push(pop() & pop())
			case 0x1c: // minus
				b, a := pop(), pop()
				push(a - b)
			case 0x1e: // mul
				push(pop() * pop())
			case 0x1f: // neg
				push(-pop())
			case 0x20: // not
				push(^pop())
			case 0x21: // or
				push(pop() | pop())
			case 0x22: // plus
				push(pop() + pop())
			case 0x23: // plus_uconst
				push(pop() + c.uleb())
			case 0x24: // shl
				b, a := pop(), pop()
				push(a << b)
			case 0x25: // shr
				b, a := pop(), pop()
				push(a >> b)
			case 0x26: // shra
				b, a := pop(), pop()
				push(uint64(int64(a) >> b))
			case 0x27: // xor
				push(pop() ^ pop())
			case 0x29, 0x2a, 0x2b, 0x2c, 0x2d, 0x2e: // eq ge gt le lt ne
				b, a := int64(pop()), int64(pop())
				var t bool
				switch op {
				case 0x29:
					t = a == b
				case 0x2a:
					t = a >= b
				case 0x2b:
					t = a > b
				case 0x2c:
					t = a <= b
				case 0x2d:
					t = a < b
				case 0x2e:
					t = a != b
				}
				if t {
					push(1)
				} else {
					push(0)
				}
			case 0x2f: // skip
				c.pos += int(int16(c.u16()))
			case 0x28: // bra
				off := int(int16(c.u16()))
				if pop() != 0 {
					c.pos += off
				}
			case 0x96: // nop
			default:
				return 0, false
			}
		}
	}
	if c.bad || len(st) == 0 {
		return 0, false
	}
	return st[len(st)-1], true
}
