// Package bpfrec is the eBPF recorder: it loads bpf/recorder.bpf.c, which
// keeps each recorded thread's ring in kernel task-local storage, and reads
// those rings back when a process is frozen.
package bpfrec

//go:generate clang -O2 -fdebug-compilation-dir=. -g -target bpf -mcpu=v3 -D__TARGET_ARCH_x86 -Wall -Wno-unused-function -I ../../bpf/include -c ../../bpf/recorder.bpf.c -o recorder.bpf.o

import (
	"bytes"
	_ "embed"
	"errors"
	"fmt"
	"os"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/btf"
	"github.com/cilium/ebpf/link"
	"github.com/cilium/ebpf/rlimit"
	"golang.org/x/sys/unix"

	"github.com/zxan/mortem/internal/event"
	"github.com/zxan/mortem/internal/proc"
	"github.com/zxan/mortem/internal/sys"
)

//go:embed recorder.bpf.o
var object []byte

const (
	maxNR = 512
	// MaxRingBytes bounds one ring (hash map values may be up to ~4 MiB).
	MaxRingBytes = 1 << 20
	pidfdThread  = unix.O_EXCL // PIDFD_THREAD
	// Cap is the eBPF recorder's payload limit, fixed at compile time (CAP in
	// recorder.bpf.c) so its looping captures verify as global functions.
	Cap = 256
)

// DefaultGeometry is 129 KiB per thread: 1024 events and 32 KiB of payloads.
var DefaultGeometry = event.Geometry{Events: 1024, Arena: 32768, MaxCap: Cap}

// DefaultThreads is how many thread rings are kept (preallocated).
const DefaultThreads = 256

// Recorder is a loaded, attached eBPF recorder.
type Recorder struct {
	geo   event.Geometry
	coll  *ebpf.Collection
	links []link.Link
}

// Options configures the recorder.
type Options struct {
	Geometry event.Geometry
	Threads  int    // rings kept; the least recently used are evicted beyond this
	Trace    []bool // syscalls to record, by number; nil records all
	WatchAll bool   // record every task on the system, not just tracked ones
	// Watch enables crash capture in the kernel (watch mode).
	Watch *Watch
}

// Watch configures system-wide crash capture.
type Watch struct {
	Signals uint64 // bit n: a fatal signal n produces a crash record
	Cgroup  string // only record tasks in this cgroup (a cgroup2 directory)
}

// Load loads and attaches the recorder. It needs CAP_BPF and CAP_PERFMON
// (or root).
func Load(o Options) (*Recorder, error) {
	g := o.Geometry
	if g.MaxCap != Cap {
		return nil, fmt.Errorf("bpfrec: the eBPF recorder captures exactly %d bytes per payload", Cap)
	}
	if err := g.Validate(); err != nil {
		return nil, err
	}
	if g.Size() > MaxRingBytes {
		return nil, fmt.Errorf("bpfrec: ring of %d bytes exceeds %d bytes; use fewer events or a smaller arena", g.Size(), MaxRingBytes)
	}
	rlimit.RemoveMemlock() // only matters before Linux 5.11's memcg accounting
	spec, err := ebpf.LoadCollectionSpecFromReader(bytes.NewReader(object))
	if err != nil {
		return nil, err
	}
	blob := &btf.Struct{Name: "ring_blob", Size: uint32(g.Size()), Members: []btf.Member{{
		Name: "b", Type: &btf.Array{Index: &btf.Int{Name: "u32", Size: 4}, Type: &btf.Int{Name: "u8", Size: 1}, Nelems: uint32(g.Size())},
	}}}
	for _, name := range []string{"rings", "blank"} {
		spec.Maps[name].ValueSize = uint32(g.Size())
		spec.Maps[name].Value = blob
	}
	if o.Threads <= 0 {
		o.Threads = DefaultThreads
	}
	spec.Maps["rings"].MaxEntries = uint32(o.Threads)
	consts := map[string]any{
		"ev_mask": uint32(g.Events - 1), "arena_mask": uint32(g.Arena - 1),
		"arena_off": uint32(event.HeaderSize + g.Events*event.RecordSize),
		"watch_all": o.WatchAll, "self_tgid": uint32(os.Getpid()),
	}
	if o.Watch != nil {
		consts["report_mask"] = o.Watch.Signals
		consts["use_cgroup"] = o.Watch.Cgroup != ""
	} else {
		// Crash capture is only for watch mode; skip its verification.
		delete(spec.Programs, "fl_crash")
		delete(spec.Programs, "fl_group_exit")
		delete(spec.Maps, "crashes")
		delete(spec.Maps, "pending")
	}
	for name, v := range consts {
		if err := spec.Variables[name].Set(v); err != nil {
			return nil, fmt.Errorf("bpfrec: setting %s: %w", name, err)
		}
	}
	var copts ebpf.CollectionOptions
	if os.Getenv("MORTEM_VERIFIER_STATS") != "" {
		copts.Programs.LogLevel = ebpf.LogLevelStats
	}
	coll, err := ebpf.NewCollectionWithOptions(spec, copts)
	if err == nil && copts.Programs.LogLevel != 0 {
		for name, p := range coll.Programs {
			fmt.Fprintf(os.Stderr, "verifier: %-20s %s", name, p.VerifierLog)
		}
	}
	if err != nil {
		var ve *ebpf.VerifierError
		if errors.As(err, &ve) {
			return nil, fmt.Errorf("bpfrec: verifier rejected the recorder: %+v", ve)
		}
		return nil, fmt.Errorf("bpfrec: loading: %w", err)
	}
	r := &Recorder{geo: g, coll: coll}
	if o.Watch != nil && o.Watch.Cgroup != "" {
		fd, err := unix.Open(o.Watch.Cgroup, unix.O_RDONLY|unix.O_DIRECTORY, 0)
		if err == nil {
			err = coll.Maps["cgroups"].Put(uint32(0), uint32(fd))
			unix.Close(fd)
		}
		if err != nil {
			r.Close()
			return nil, fmt.Errorf("bpfrec: cgroup %s: %w", o.Watch.Cgroup, err)
		}
	}
	if err := r.fillMeta(o.Trace); err != nil {
		r.Close()
		return nil, err
	}
	for name, prog := range coll.Programs {
		l, err := link.AttachTracing(link.TracingOptions{Program: prog, AttachType: spec.Programs[name].AttachType})
		if err != nil {
			r.Close()
			return nil, fmt.Errorf("bpfrec: attaching %s: %w", name, err)
		}
		r.links = append(r.links, l)
	}
	return r, nil
}

type capspec struct{ Kind, Arg, Len, Flags uint8 }

type sysmeta struct {
	Trace, Fold, Msg, Pad uint8
	Cap                   [2]capspec
}

func b2u(b bool) uint8 {
	if b {
		return 1
	}
	return 0
}

// fillMeta loads each syscall's recording and capture rules from the same
// table the ptrace recorder uses.
func (r *Recorder) fillMeta(trace []bool) error {
	m := r.coll.Maps["meta"]
	for nr := 0; nr < maxNR; nr++ {
		s := sys.Lookup(nr)
		on := trace == nil || (nr < len(trace) && trace[nr])
		v := sysmeta{Trace: b2u(on), Fold: b2u(s.Fold), Msg: b2u(s.Msg)}
		for i, c := range s.Caps {
			cs := capspec{Kind: uint8(c.Kind), Arg: uint8(c.Arg), Len: uint8(c.Len)}
			if c.Len == sys.LenRet {
				cs.Len = 0xff
			}
			if c.Kind == sys.CapFixed {
				cs.Len = c.Fixed
			}
			if c.Exit {
				cs.Flags |= 1
			}
			if c.LenPtr {
				cs.Flags |= 2
			}
			v.Cap[i] = cs
		}
		if err := m.Put(uint32(nr), v); err != nil {
			return fmt.Errorf("bpfrec: meta[%d]: %w", nr, err)
		}
	}
	return nil
}

// Close detaches and unloads the recorder.
func (r *Recorder) Close() {
	for _, l := range r.links {
		l.Close()
	}
	r.coll.Close()
}

// Geometry is the ring geometry in use.
func (r *Recorder) Geometry() event.Geometry { return r.geo }

func pidfd(tgid, tid int) (int, error) {
	flags := 0
	if tid != tgid {
		flags = pidfdThread
	}
	return unix.PidfdOpen(tid, flags)
}

// Track starts recording every thread of pid. Threads and processes it
// creates afterwards are recorded automatically.
func (r *Recorder) Track(pid int) error {
	tids, err := proc.Tasks(pid)
	if err != nil {
		return err
	}
	for _, tid := range tids {
		fd, err := pidfd(pid, tid)
		if err != nil {
			continue // thread exited meanwhile
		}
		err = r.coll.Maps["tracked"].Update(int32(fd), uint32(1), ebpf.UpdateAny)
		unix.Close(fd)
		if err != nil {
			return fmt.Errorf("bpfrec: tracking %d: %w", tid, err)
		}
	}
	return nil
}

// Rings returns the rings of every recorded thread of tgid, including
// threads that have exited and whose rings were not yet evicted.
func (r *Recorder) Rings(tgid int) ([]*event.Ring, error) {
	var out []*event.Ring
	rings := r.coll.Maps["rings"]
	buf := make([]byte, r.geo.Size())
	var key uint64
	it := rings.Iterate()
	var keys []uint64
	for it.Next(&key, &buf) {
		if int(key>>32) == tgid {
			keys = append(keys, key)
		}
	}
	if err := it.Err(); err != nil {
		return nil, err
	}
	for _, k := range keys {
		if err := rings.Lookup(k, &buf); err != nil {
			continue
		}
		if ring, err := event.Parse(r.geo, buf); err == nil && ring.Written() > 0 {
			out = append(out, ring)
		}
	}
	return out, nil
}

// Supported reports why the eBPF recorder cannot run here, or nil.
func Supported() error {
	if _, err := os.Stat("/sys/kernel/btf/vmlinux"); err != nil {
		return errors.New("the kernel exposes no BTF (/sys/kernel/btf/vmlinux)")
	}
	var hdr unix.CapUserHeader
	var data [2]unix.CapUserData
	hdr.Version = unix.LINUX_CAPABILITY_VERSION_3
	if err := unix.Capget(&hdr, &data[0]); err != nil {
		return err
	}
	has := func(c int) bool { return data[c/32].Effective&(1<<(c%32)) != 0 }
	if !(has(unix.CAP_SYS_ADMIN) || (has(unix.CAP_BPF) && has(unix.CAP_PERFMON))) {
		return errors.New("needs root, or CAP_BPF and CAP_PERFMON")
	}
	return nil
}
