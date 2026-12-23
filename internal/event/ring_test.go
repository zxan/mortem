package event

import (
	"bytes"
	"encoding/binary"
	"testing"

	"github.com/zxan/faultline/internal/sys"
)

var geo = Geometry{Events: 8, Arena: 64, MaxCap: 16}

func syscall(r *Ring, ts uint64, name string, a0 uint64, ret int64, payload string) {
	r.Enter(ts, sys.Number(name), [6]uint64{a0})
	if payload != "" {
		r.Capture([2]sys.Payload{{Data: []byte(payload)}})
	}
	r.Exit(ts+1, ret)
}

func TestFoldAndOrder(t *testing.T) {
	r := NewRing(geo, 10, 10)
	syscall(r, 100, "openat", 0, -2, "/etc/missing")
	for i := uint64(0); i < 1000; i++ {
		syscall(r, 200+i*10, "read", 3, 4096, "chunk")
	}
	syscall(r, 20000, "read", 3, -9, "")
	ev := r.Events()
	if len(ev) != 3 {
		t.Fatalf("want 3 events after folding, got %d: %+v", len(ev), ev)
	}
	if ev[1].Count != 1000 || ev[1].TS != 200 || ev[1].TSEnd != 200+999*10+1 {
		t.Errorf("fold: %+v", ev[1])
	}
	if string(ev[1].Cap[0]) != "chunk" {
		t.Errorf("folded event keeps the first payload, got %q", ev[1].Cap[0])
	}
	if !ev[2].Failed() || ev[2].Errno() != "EBADF" {
		t.Errorf("error after successes must not fold: %+v", ev[2])
	}
	if string(ev[0].Cap[0]) != "/etc/missing" {
		t.Errorf("path payload: %q", ev[0].Cap[0])
	}
}

func TestOverwrite(t *testing.T) {
	r := NewRing(geo, 1, 1)
	for i := 0; i < 20; i++ {
		syscall(r, uint64(i*10), "openat", 0, 3, "/path/to/a/long/file/name")
	}
	ev := r.Events()
	if len(ev) != geo.Events || ev[0].TS != 120 {
		t.Fatalf("ring should keep the newest %d events, got %d starting at %d", geo.Events, len(ev), ev[0].TS)
	}
	// Each capture is truncated to MaxCap; the arena only holds the newest ~4.
	if !ev[len(ev)-1].Payload(0).Trunc || len(ev[len(ev)-1].Cap[0]) != geo.MaxCap {
		t.Errorf("newest payload should be kept, truncated: %+v", ev[len(ev)-1])
	}
	if ev[0].Cap[0] != nil {
		t.Errorf("oldest payload was overwritten in the arena and must not be returned: %q", ev[0].Cap[0])
	}
}

func TestInflightAndPush(t *testing.T) {
	r := NewRing(geo, 7, 7)
	r.Push(5, Signal, [6]uint64{15, 0, 99, 1000}, []byte("killer"))
	r.Enter(10, sys.Number("read"), [6]uint64{0})
	ev := r.Events()
	if ev[0].Kind != Signal || string(ev[0].Cap[0]) != "killer" {
		t.Errorf("push: %+v", ev[0])
	}
	if ev[1].Flags&FInflight == 0 || ev[1].Failed() {
		t.Errorf("in-flight read: %+v", ev[1])
	}
	if got := ev[1].Call(); got != "read(0, NULL, 0) <unfinished>" {
		t.Errorf("call text %q", got)
	}
}

// TestParse round-trips a ring through the wire layout the eBPF recorder uses.
func TestParse(t *testing.T) {
	r := NewRing(geo, 42, 41)
	syscall(r, 100, "openat", 0, -2, "/etc/x")
	syscall(r, 200, "close", 3, 0, "")
	r.Enter(300, sys.Number("read"), [6]uint64{5})

	var buf bytes.Buffer
	le := binary.LittleEndian
	binary.Write(&buf, le, [3]uint64{r.head, r.dpos, r.enterDpos})
	binary.Write(&buf, le, [4]uint32{r.TID, r.TGID, r.cur + 1, 0})
	binary.Write(&buf, le, uint64(0)) // reserved
	for _, e := range r.ev {
		binary.Write(&buf, le, e)
	}
	buf.Write(r.arena)
	if buf.Len() != geo.Size() {
		t.Fatalf("wire size %d, want %d", buf.Len(), geo.Size())
	}
	p, err := Parse(geo, buf.Bytes())
	if err != nil {
		t.Fatal(err)
	}
	a, b := r.Events(), p.Events()
	if len(a) != len(b) || p.TID != 42 || p.TGID != 41 {
		t.Fatalf("parse mismatch: %d vs %d events", len(a), len(b))
	}
	for i := range a {
		if a[i].Call() != b[i].Call() || a[i].TS != b[i].TS {
			t.Errorf("event %d: %q vs %q", i, a[i].Call(), b[i].Call())
		}
	}
}

func TestRestart(t *testing.T) {
	r := NewRing(geo, 1, 1)
	read := sys.Number("read")
	r.Enter(100, read, [6]uint64{3})
	r.Exit(200, -512) // interrupted (ERESTARTSYS)
	if r.Enter(250, sys.Number("restart_syscall"), [6]uint64{}) {
		t.Fatal("restart_syscall should continue the interrupted record, not start one")
	}
	ev := r.Events()
	if len(ev) != 1 || ev[0].Flags&FInflight == 0 || ev[0].TS != 100 {
		t.Fatalf("interrupted read should stay one in-flight record from t=100: %+v", ev)
	}
	r.Exit(900, 1)
	if ev = r.Events(); ev[0].TSEnd != 900 || ev[0].Ret != 1 || ev[0].Flags != 0 {
		t.Fatalf("restarted read should complete the original record: %+v", ev[0])
	}
	// A different syscall after an interruption (a signal handler) closes it.
	r.Enter(1000, read, [6]uint64{3})
	r.Exit(1100, -512)
	r.Enter(1200, sys.Number("write"), [6]uint64{1})
	ev = r.Events()
	if ev[1].Flags&FInflight != 0 || !sys.Restarted(ev[1].Ret) || ev[2].Nr != uint16(sys.Number("write")) {
		t.Fatalf("handler syscall should close the interrupted record: %+v", ev[1:])
	}
}
