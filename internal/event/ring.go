package event

import (
	"encoding/binary"
	"errors"
	"fmt"
	"sort"

	"github.com/zxan/faultline/internal/sys"
)

// Wire layout, shared with bpf/recorder.bpf.c. Little-endian, natural alignment.
//
//	struct fl_ring_hdr {           // 48 bytes
//	    u64 head;                  // events ever written; slot = head & (events-1)
//	    u64 dpos;                  // arena bytes ever written
//	    u64 enter_dpos;            // dpos when the in-flight syscall entered
//	    u32 tid, tgid;
//	    u32 cur;                   // 1 + slot of the in-flight syscall; 0 = none
//	    u32 flags;                 // RingExited
//	    u64 reserved;
//	};
//	struct fl_event {              // 96 bytes
//	    u64 ts, ts_end; s64 ret; u64 args[6];
//	    u32 tid, count, dpos; u16 dlen[2];
//	    u16 nr, kind, flags, aux;
//	};
//	then events[N], then arena[A + Slack]
const (
	HeaderSize = 48
	RecordSize = 96
	NoSlot     = ^uint32(0)
	RingExited = 1
)

// Geometry sizes a ring. Events and Arena must be powers of two.
type Geometry struct {
	Events int // record slots
	Arena  int // payload bytes
	MaxCap int // largest single capture; two fit in the slack after the arena
}

// Slack is the overflow area after the arena that lets a payload written near
// the end run past it instead of wrapping (which keeps the eBPF writer
// simple). Payloads never exceed 2*MaxCap; the eBPF verifier can only prove
// 4*MaxCap, because it cannot relate a payload's offset to its length.
func (g Geometry) Slack() int { return 4 * g.MaxCap }

// Size is the byte size of a ring with this geometry.
func (g Geometry) Size() int { return HeaderSize + g.Events*RecordSize + g.Arena + g.Slack() }

// Validate checks the power-of-two constraints.
func (g Geometry) Validate() error {
	pow2 := func(n int) bool { return n > 0 && n&(n-1) == 0 }
	if !pow2(g.Events) || !pow2(g.Arena) || g.MaxCap <= 0 || g.MaxCap > g.Arena {
		return fmt.Errorf("ring geometry %+v: events and arena must be powers of two, 0 < max capture <= arena", g)
	}
	return nil
}

type record struct {
	TS, TSEnd uint64
	Ret       int64
	Args      [6]uint64
	TID       uint32
	Count     uint32
	DPos      uint32
	DLen      [2]uint16
	Nr        uint16
	Kind      Kind
	Flags     uint16
	Aux       uint16
}

// Ring holds the recent history of one thread.
type Ring struct {
	Geo       Geometry
	TID, TGID uint32
	Exited    bool

	head, dpos, enterDpos uint64
	cur                   uint32
	ev                    []record
	arena                 []byte
}

// NewRing allocates an empty ring.
func NewRing(g Geometry, tid, tgid uint32) *Ring {
	return &Ring{Geo: g, TID: tid, TGID: tgid, cur: NoSlot,
		ev: make([]record, g.Events), arena: make([]byte, g.Arena+g.Slack())}
}

// Written is the number of events ever recorded (including overwritten ones).
func (r *Ring) Written() uint64 { return r.head }

func (r *Ring) slot(i uint64) *record { return &r.ev[i&uint64(r.Geo.Events-1)] }

// Enter records a syscall entry. It stays in flight until Exit. Restarting
// an interrupted call continues its record instead.
func (r *Ring) Enter(ts uint64, nr int, args [6]uint64) bool {
	if r.cur != NoSlot {
		if p := &r.ev[r.cur]; p.Flags&FRestart != 0 {
			if p.Nr == uint16(nr) || uint16(nr) == nrRestartSyscall {
				p.Flags &^= FRestart
				return false
			}
			p.Flags &^= FRestart | FInflight // a signal handler ran instead
			p.TSEnd = ts
		}
	}
	r.cur = uint32(r.head & uint64(r.Geo.Events-1))
	r.enterDpos = r.dpos
	*r.slot(r.head) = record{TS: ts, Args: args, TID: r.TID, Count: 1, DPos: uint32(r.dpos),
		Nr: uint16(nr), Kind: Syscall, Flags: FInflight}
	r.head++
	return true
}

// Capture attaches payloads to the in-flight syscall. Both payloads of one
// call are stored contiguously, so call it once per call with both.
func (r *Ring) Capture(caps [2]sys.Payload) {
	if r.cur == NoSlot {
		return
	}
	e := &r.ev[r.cur]
	e.DPos = uint32(r.dpos)
	for i, p := range caps {
		d := p.Data
		if len(d) > r.Geo.MaxCap {
			d, p.Trunc = d[:r.Geo.MaxCap], true
		}
		copy(r.arena[r.dpos&uint64(r.Geo.Arena-1):], d)
		r.dpos += uint64(len(d))
		e.DLen[i] = uint16(len(d))
		if p.Trunc {
			e.Flags |= FTrunc0 << i
		}
		if p.Fault {
			e.Flags |= FFault0 << i
		}
	}
}

// Exit completes the in-flight syscall, folding it into the previous event
// when sys.CanFold allows.
func (r *Ring) Exit(ts uint64, ret int64) {
	if r.cur == NoSlot {
		return
	}
	cur := r.cur
	e := &r.ev[cur]
	if sys.Restarted(ret) {
		e.Ret = ret
		e.Flags |= FRestart
		return
	}
	r.cur = NoSlot
	e.TSEnd, e.Ret = ts, ret
	e.Flags &^= FInflight
	if r.head < 2 {
		return
	}
	// Fold only if nothing was recorded after this call's entry: a clone's
	// ThreadStart event lands between its entry and exit.
	if uint64(cur) != (r.head-1)&uint64(r.Geo.Events-1) {
		return
	}
	p := r.slot(r.head - 2)
	if p.Kind != Syscall || p.Flags&FInflight != 0 || p.Nr != e.Nr || p.Count == ^uint32(0) ||
		!sys.CanFold(int(e.Nr), p.Args[0], e.Args[0], p.Ret, ret) {
		return
	}
	p.Count++
	p.TSEnd, p.Ret = ts, ret
	r.head--
	r.dpos = r.enterDpos // drop the folded call's payload; the first one is kept
}

// Push records a non-syscall event with an optional payload.
func (r *Ring) Push(ts uint64, k Kind, args [6]uint64, payload []byte) {
	if len(payload) > r.Geo.MaxCap {
		payload = payload[:r.Geo.MaxCap]
	}
	*r.slot(r.head) = record{TS: ts, TSEnd: ts, Args: args, TID: r.TID, Count: 1,
		DPos: uint32(r.dpos), DLen: [2]uint16{uint16(len(payload))}, Kind: k}
	copy(r.arena[r.dpos&uint64(r.Geo.Arena-1):], payload)
	r.dpos += uint64(len(payload))
	r.head++
}

// Events decodes the ring, oldest first.
func (r *Ring) Events() []Event {
	n := r.head
	if n > uint64(r.Geo.Events) {
		n = uint64(r.Geo.Events)
	}
	out := make([]Event, 0, n)
	for i := r.head - n; i < r.head; i++ {
		rec := r.slot(i)
		e := Event{TS: rec.TS, TSEnd: rec.TSEnd, Ret: rec.Ret, Args: rec.Args, TID: rec.TID,
			Count: rec.Count, Nr: rec.Nr, Kind: rec.Kind, Flags: rec.Flags}
		total := uint32(rec.DLen[0]) + uint32(rec.DLen[1])
		// Payload bytes are valid until the arena has wrapped past them.
		if total > 0 && uint32(r.dpos)-rec.DPos <= uint32(r.Geo.Arena) && total <= uint32(r.Geo.Slack()) {
			off := int(rec.DPos & uint32(r.Geo.Arena-1))
			d := r.arena[off : off+int(total)]
			e.Cap[0] = append([]byte(nil), d[:rec.DLen[0]]...)
			e.Cap[1] = append([]byte(nil), d[rec.DLen[0]:]...)
		} else if total > 0 {
			e.Flags |= FTrunc0 // payload was overwritten: say so rather than show nothing
		}
		out = append(out, e)
	}
	return out
}

// Parse decodes a ring from its wire form (as copied out of a BPF map).
func Parse(g Geometry, b []byte) (*Ring, error) {
	if len(b) < g.Size() {
		return nil, errors.New("event: short ring buffer")
	}
	le := binary.LittleEndian
	r := NewRing(g, le.Uint32(b[24:]), le.Uint32(b[28:]))
	r.head, r.dpos, r.enterDpos = le.Uint64(b), le.Uint64(b[8:]), le.Uint64(b[16:])
	r.cur = le.Uint32(b[32:]) - 1 // wire 0 (none, as zero-filled BPF storage starts) maps to NoSlot
	r.Exited = le.Uint32(b[36:])&RingExited != 0
	for i := range r.ev {
		o := b[HeaderSize+i*RecordSize:]
		e := &r.ev[i]
		e.TS, e.TSEnd, e.Ret = le.Uint64(o), le.Uint64(o[8:]), int64(le.Uint64(o[16:]))
		for j := range e.Args {
			e.Args[j] = le.Uint64(o[24+8*j:])
		}
		e.TID, e.Count, e.DPos = le.Uint32(o[72:]), le.Uint32(o[76:]), le.Uint32(o[80:])
		e.DLen = [2]uint16{le.Uint16(o[84:]), le.Uint16(o[86:])}
		e.Nr, e.Kind, e.Flags = le.Uint16(o[88:]), Kind(le.Uint16(o[90:])), le.Uint16(o[92:])
	}
	copy(r.arena, b[HeaderSize+g.Events*RecordSize:])
	return r, nil
}

// Merge interleaves the events of several rings by time.
func Merge(rings []*Ring) []Event {
	var all []Event
	for _, r := range rings {
		all = append(all, r.Events()...)
	}
	sort.SliceStable(all, func(i, j int) bool { return all[i].TS < all[j].TS })
	return all
}
