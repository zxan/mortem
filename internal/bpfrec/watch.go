package bpfrec

import (
	"bytes"
	"encoding/binary"
	"errors"

	"github.com/cilium/ebpf/ringbuf"
)

// Limits of a crash record, as in recorder.bpf.c.
const (
	crashStack = 16384
	crashVMAs  = 64
)

// VMA is a memory mapping captured by the kernel at the crash.
type VMA struct {
	Start, End, Pgoff, Ino uint64
	Dev, Flags             uint32
	Name                   [48]byte
}

// Crash is a crash record: what the kernel captured as a fatal signal was
// delivered (mirrors struct crash_rec).
type Crash struct {
	Tgid, Tid uint32
	Sig, Code int32
	Addr, TS  uint64
	Regs      [21]uint64 // struct pt_regs: r15 ... ss, the order of unix.PtraceRegs
	Code16    [16]byte
	Comm      [16]byte
	SP        uint64
	StackLen  uint32
	NVMA      uint32
	VMAStatus int32 // 1: kernel lacks the VMA iterator; <0: iterator error
	ExeLen    uint32
	ExeIno    uint64
	Exe       [512]byte // the executable's path from its mount's root
	VMAs      [crashVMAs]VMA
	Stack     [crashStack]byte
}

// Crashes returns a reader of crash records (watch mode only).
func (r *Recorder) Crashes() (*ringbuf.Reader, error) {
	m := r.coll.Maps["crashes"]
	if m == nil {
		return nil, errors.New("bpfrec: crash capture is not loaded (watch mode only)")
	}
	return ringbuf.NewReader(m)
}

// ParseCrash decodes a crash record.
func ParseCrash(b []byte) (*Crash, error) {
	var c Crash
	if err := binary.Read(bytes.NewReader(b), binary.LittleEndian, &c); err != nil {
		return nil, err
	}
	if c.NVMA > crashVMAs || c.StackLen > crashStack {
		return nil, errors.New("bpfrec: corrupt crash record")
	}
	return &c, nil
}

// ExePath is the executable's path as captured (relative to its mount's root).
func (c *Crash) ExePath() string {
	n := c.ExeLen
	if n > uint32(len(c.Exe)) {
		n = uint32(len(c.Exe))
	}
	return string(c.Exe[:n])
}
