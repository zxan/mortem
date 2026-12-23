// Package unwind reconstructs call stacks from registers and stack memory
// using DWARF call frame information (.eh_frame / .debug_frame), the same
// tables C++ exception handling relies on, so it works on optimized code
// without frame pointers.
package unwind

import (
	"encoding/binary"
	"errors"
	"sort"

	"github.com/zxan/faultline/internal/symbol"
)

// x86-64 DWARF register numbers.
const (
	RAX, RDX, RCX, RBX, RSI, RDI, RBP, RSP = 0, 1, 2, 3, 4, 5, 6, 7
	R8, R9, R10, R11, R12, R13, R14, R15   = 8, 9, 10, 11, 12, 13, 14, 15
	RA                                     = 16 // return address column (rip)
	NumRegs                                = 17
)

var errCFI = errors.New("unwind: malformed CFI")

type cursor struct {
	b   []byte
	pos int
	bad bool
}

func (c *cursor) take(n int) []byte {
	if c.pos+n > len(c.b) || n < 0 {
		c.bad = true
		c.pos = len(c.b)
		return make([]byte, n&0xff)
	}
	s := c.b[c.pos : c.pos+n]
	c.pos += n
	return s
}
func (c *cursor) u8() uint8   { return c.take(1)[0] }
func (c *cursor) u16() uint16 { return binary.LittleEndian.Uint16(c.take(2)) }
func (c *cursor) u32() uint32 { return binary.LittleEndian.Uint32(c.take(4)) }
func (c *cursor) u64() uint64 { return binary.LittleEndian.Uint64(c.take(8)) }

func (c *cursor) uleb() uint64 {
	var v uint64
	for shift := uint(0); ; shift += 7 {
		b := c.u8()
		if shift < 64 {
			v |= uint64(b&0x7f) << shift
		}
		if b&0x80 == 0 || c.bad {
			return v
		}
	}
}

func (c *cursor) sleb() int64 {
	var v int64
	var shift uint
	for {
		b := c.u8()
		if shift < 64 {
			v |= int64(b&0x7f) << shift
		}
		shift += 7
		if b&0x80 == 0 || c.bad {
			if shift < 64 && b&0x40 != 0 {
				v |= -1 << shift
			}
			return v
		}
	}
}

// Pointer encodings (DW_EH_PE_*).
const (
	peAbsptr  = 0x00
	peUleb    = 0x01
	peUdata2  = 0x02
	peUdata4  = 0x03
	peUdata8  = 0x04
	peSleb    = 0x09
	peSdata2  = 0x0a
	peSdata4  = 0x0b
	peSdata8  = 0x0c
	pePcrel   = 0x10
	peDatarel = 0x30
	peOmit    = 0xff
)

func (c *cursor) ptr(enc byte, secAddr uint64) uint64 {
	if enc == peOmit {
		return 0
	}
	field := secAddr + uint64(c.pos)
	var v uint64
	switch enc & 0x0f {
	case peAbsptr, peUdata8, peSdata8:
		v = c.u64()
	case peUleb:
		v = c.uleb()
	case peUdata2:
		v = uint64(c.u16())
	case peUdata4:
		v = uint64(c.u32())
	case peSleb:
		v = uint64(c.sleb())
	case peSdata2:
		v = uint64(int64(int16(c.u16())))
	case peSdata4:
		v = uint64(int64(int32(c.u32())))
	default:
		c.bad = true
	}
	if enc&0x70 == pePcrel {
		v += field
	}
	return v
}

// entry reads a CFI entry header at off: it returns the cursor positioned
// after the CIE id/pointer field, that field, the entry's end, and whether
// the entry uses the 64-bit DWARF format.
func entry(b []byte, off int) (c *cursor, id uint64, end int, dwarf64 bool) {
	c = &cursor{b: b, pos: off}
	length := uint64(c.u32())
	if dwarf64 = length == 0xffffffff; dwarf64 {
		length = c.u64()
	}
	end = c.pos + int(length)
	if dwarf64 {
		id = c.u64()
	} else {
		id = uint64(c.u32())
	}
	if end > len(b) || end < c.pos || length > uint64(len(b)) {
		c.bad = true
	}
	return c, id, end, dwarf64
}

type cie struct {
	codeAlign uint64
	dataAlign int64
	raReg     uint64
	fdeEnc    byte
	aug       bool // 'z' augmentation: FDEs carry an augmentation length
	signal    bool // 'S': frames described by this CIE are signal trampolines
	initial   []byte
}

type fde struct {
	lo, hi uint64
	off    int // offset of the entry in its section
	cieOff int
}

// table indexes one CFI section of one file.
type table struct {
	sec   symbol.Section
	eh    bool // .eh_frame (vs .debug_frame)
	fdes  []fde
	cies  map[int]*cie
	built bool
}

func (t *table) build() {
	t.built = true
	t.cies = map[int]*cie{}
	b := t.sec.Data
	for off := 0; off+4 <= len(b); {
		if binary.LittleEndian.Uint32(b[off:]) == 0 {
			if t.eh {
				break // terminator
			}
			off += 4
			continue
		}
		c, id, end, _ := entry(b, off)
		if c.bad {
			break
		}
		isCIE := (t.eh && id == 0) || (!t.eh && (id == 0xffffffff || id == ^uint64(0)))
		if !isCIE {
			cieOff := int(id)
			if t.eh {
				cieOff = c.pos - 4 - int(id) // relative to the pointer field itself
			}
			if ci := t.cie(cieOff); ci != nil {
				lo := c.ptr(ci.fdeEnc, t.sec.Addr)
				n := c.ptr(ci.fdeEnc&0x0f, t.sec.Addr)
				if !c.bad && n > 0 {
					t.fdes = append(t.fdes, fde{lo: lo, hi: lo + n, off: off, cieOff: cieOff})
				}
			}
		}
		off = end
	}
	sort.Slice(t.fdes, func(i, j int) bool { return t.fdes[i].lo < t.fdes[j].lo })
}

func (t *table) cie(off int) *cie {
	if ci, ok := t.cies[off]; ok {
		return ci
	}
	ci := t.parseCIE(off)
	t.cies[off] = ci
	return ci
}

func (t *table) parseCIE(off int) *cie {
	b := t.sec.Data
	if off < 0 || off+4 > len(b) {
		return nil
	}
	c, _, end, _ := entry(b, off)
	if c.bad {
		return nil
	}
	ci := &cie{fdeEnc: peAbsptr}
	version := c.u8()
	var augStr []byte
	for {
		ch := c.u8()
		if ch == 0 || c.bad {
			break
		}
		augStr = append(augStr, ch)
	}
	if version >= 4 {
		c.u8() // address_size
		c.u8() // segment_selector_size
	}
	ci.codeAlign = c.uleb()
	ci.dataAlign = c.sleb()
	if version == 1 {
		ci.raReg = uint64(c.u8())
	} else {
		ci.raReg = c.uleb()
	}
	if len(augStr) > 0 && augStr[0] == 'z' {
		ci.aug = true
		augLen := int(c.uleb())
		augEnd := c.pos + augLen
		for _, a := range augStr[1:] {
			switch a {
			case 'R':
				ci.fdeEnc = c.u8()
			case 'L':
				c.u8()
			case 'P':
				enc := c.u8()
				c.ptr(enc&0x7f, t.sec.Addr) // personality routine; may be indirect
			case 'S':
				ci.signal = true
			}
		}
		c.pos = augEnd
	} else {
		for _, a := range augStr {
			if a == 'S' {
				ci.signal = true
			}
		}
	}
	if c.bad || c.pos > end {
		return nil
	}
	ci.initial = b[c.pos:end]
	return ci
}

// find returns the FDE covering vaddr and its instructions.
func (t *table) find(vaddr uint64) (*cie, *fde, []byte) {
	if !t.built {
		t.build()
	}
	i := sort.Search(len(t.fdes), func(i int) bool { return t.fdes[i].lo > vaddr }) - 1
	if i < 0 || vaddr >= t.fdes[i].hi {
		return nil, nil, nil
	}
	f := &t.fdes[i]
	ci := t.cie(f.cieOff)
	if ci == nil {
		return nil, nil, nil
	}
	c, _, end, _ := entry(t.sec.Data, f.off)
	c.ptr(ci.fdeEnc, t.sec.Addr)
	c.ptr(ci.fdeEnc&0x0f, t.sec.Addr)
	if ci.aug {
		c.pos += int(c.uleb())
	}
	if c.bad || c.pos > end {
		return nil, nil, nil
	}
	return ci, f, t.sec.Data[c.pos:end]
}

// Register rules.
type ruleKind uint8

const (
	ruleSame ruleKind = iota // value unchanged from the callee (default)
	ruleUndef
	ruleOffset    // saved at CFA+off
	ruleValOffset // value is CFA+off
	ruleReg       // value is in another register
	ruleExpr      // saved at the address an expression computes
	ruleValExpr   // value is what an expression computes
)

type rule struct {
	kind ruleKind
	off  int64
	reg  uint64
	expr []byte
}

type row struct {
	cfaReg  uint64
	cfaOff  int64
	cfaExpr []byte
	regs    [NumRegs]rule
}

// run executes CFA instructions until the location passes target.
func run(ci *cie, insns []byte, start, target uint64, r *row, initial *row) error {
	c := &cursor{b: insns}
	loc := start
	var stack []row
	set := func(reg uint64, ru rule) {
		if reg < NumRegs {
			r.regs[reg] = ru
		}
	}
	advance := func(delta uint64) bool {
		loc += delta * ci.codeAlign
		return loc > target
	}
	for c.pos < len(insns) && !c.bad {
		op := c.u8()
		switch op >> 6 {
		case 1: // DW_CFA_advance_loc
			if advance(uint64(op & 0x3f)) {
				return nil
			}
			continue
		case 2: // DW_CFA_offset
			set(uint64(op&0x3f), rule{kind: ruleOffset, off: int64(c.uleb()) * ci.dataAlign})
			continue
		case 3: // DW_CFA_restore
			if initial != nil && op&0x3f < NumRegs {
				r.regs[op&0x3f] = initial.regs[op&0x3f]
			}
			continue
		}
		switch op {
		case 0x00: // nop
		case 0x01: // set_loc
			loc = c.u64()
			if loc > target {
				return nil
			}
		case 0x02:
			if advance(uint64(c.u8())) {
				return nil
			}
		case 0x03:
			if advance(uint64(c.u16())) {
				return nil
			}
		case 0x04:
			if advance(uint64(c.u32())) {
				return nil
			}
		case 0x05: // offset_extended
			reg := c.uleb()
			set(reg, rule{kind: ruleOffset, off: int64(c.uleb()) * ci.dataAlign})
		case 0x06: // restore_extended
			reg := c.uleb()
			if initial != nil && reg < NumRegs {
				r.regs[reg] = initial.regs[reg]
			}
		case 0x07: // undefined
			set(c.uleb(), rule{kind: ruleUndef})
		case 0x08: // same_value
			set(c.uleb(), rule{kind: ruleSame})
		case 0x09: // register
			reg := c.uleb()
			set(reg, rule{kind: ruleReg, reg: c.uleb()})
		case 0x0a: // remember_state
			stack = append(stack, *r)
		case 0x0b: // restore_state: the whole row, CFA rule included
			if len(stack) == 0 {
				return errCFI
			}
			*r = stack[len(stack)-1]
			stack = stack[:len(stack)-1]
		case 0x0c: // def_cfa
			r.cfaReg, r.cfaOff, r.cfaExpr = c.uleb(), int64(c.uleb()), nil
		case 0x0d: // def_cfa_register
			r.cfaReg, r.cfaExpr = c.uleb(), nil
		case 0x0e: // def_cfa_offset
			r.cfaOff = int64(c.uleb())
		case 0x0f: // def_cfa_expression
			r.cfaExpr = c.take(int(c.uleb()))
		case 0x10: // expression
			reg := c.uleb()
			set(reg, rule{kind: ruleExpr, expr: c.take(int(c.uleb()))})
		case 0x11: // offset_extended_sf
			reg := c.uleb()
			set(reg, rule{kind: ruleOffset, off: c.sleb() * ci.dataAlign})
		case 0x12: // def_cfa_sf
			r.cfaReg, r.cfaOff, r.cfaExpr = c.uleb(), c.sleb()*ci.dataAlign, nil
		case 0x13: // def_cfa_offset_sf
			r.cfaOff = c.sleb() * ci.dataAlign
		case 0x14: // val_offset
			reg := c.uleb()
			set(reg, rule{kind: ruleValOffset, off: int64(c.uleb()) * ci.dataAlign})
		case 0x15: // val_offset_sf
			reg := c.uleb()
			set(reg, rule{kind: ruleValOffset, off: c.sleb() * ci.dataAlign})
		case 0x16: // val_expression
			reg := c.uleb()
			set(reg, rule{kind: ruleValExpr, expr: c.take(int(c.uleb()))})
		case 0x2e: // GNU_args_size
			c.uleb()
		case 0x2f: // GNU_negative_offset_extended
			reg := c.uleb()
			set(reg, rule{kind: ruleOffset, off: -int64(c.uleb()) * ci.dataAlign})
		default:
			return errCFI
		}
	}
	if c.bad {
		return errCFI
	}
	return nil
}

// rowFor computes the unwind rules in effect at vaddr.
func rowFor(t *table, vaddr uint64) (*row, *cie, bool) {
	ci, f, insns := t.find(vaddr)
	if f == nil {
		return nil, nil, false
	}
	var init row
	if run(ci, ci.initial, f.lo, ^uint64(0), &init, nil) != nil {
		return nil, nil, false
	}
	r := init
	if run(ci, insns, f.lo, vaddr, &r, &init) != nil {
		return nil, nil, false
	}
	return &r, ci, true
}
