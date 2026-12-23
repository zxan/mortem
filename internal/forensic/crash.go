package forensic

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"syscall"
	"time"
	"unsafe"

	"golang.org/x/sys/unix"

	"github.com/zxan/faultline/internal/bpfrec"
	"github.com/zxan/faultline/internal/event"
	"github.com/zxan/faultline/internal/proc"
	"github.com/zxan/faultline/internal/ptrace"
)

// region is a block of process memory captured at the crash.
type region struct {
	base uint64
	data []byte
}

// regions serves reads from captured blocks, then from the live process if
// it still exists.
type regions struct {
	parts []region
	live  proc.Reader
}

var errGone = errors.New("forensic: memory not captured and the process is gone")

func (m regions) ReadAt(p []byte, off int64) (int, error) {
	a := uint64(off)
	for _, r := range m.parts {
		if a >= r.base && a+uint64(len(p)) <= r.base+uint64(len(r.data)) {
			return copy(p, r.data[a-r.base:]), nil
		}
	}
	if m.live != nil {
		if n, err := m.live.ReadAt(p, off); err == nil {
			return n, nil
		}
	}
	return 0, errGone
}

// FromCrash builds a snapshot from a kernel crash record and the process's
// rings. /proc is read while the process lingers (a core dump in progress
// keeps it around); otherwise the kernel-captured mappings stand in.
func FromCrash(c *bpfrec.Crash, rings []*event.Ring) *ptrace.Snapshot {
	pid := int(c.Tgid)
	s := &ptrace.Snapshot{Reason: ptrace.Crash, Pid: pid, TID: int(c.Tid), Mono: c.TS, Wall: time.Now()}
	si := &ptrace.Siginfo{Signo: c.Sig, Code: c.Code}
	si.U[0] = c.Addr
	s.Signal = si
	s.Events = event.Merge(rings)

	// Read what /proc still has, first: the process may vanish any moment.
	// A zombie's /proc files read fine but empty: alive means "has a map".
	// Read through the crashing thread: the leader may already be gone.
	via := int(c.Tid)
	maps, err := proc.ReadMaps(via)
	alive := err == nil && len(maps) > 0
	if alive {
		s.Maps = maps
		s.Argv = proc.Cmdline(via)
		s.Exe = proc.Link(via, "exe")
		s.Cwd = proc.Link(via, "cwd")
		s.Status, _ = proc.ReadStatus(fmt.Sprintf("/proc/%d/status", via))
		s.FDs = proc.FDs(via)
		if len(s.Argv) == 0 && s.Exe != "" {
			s.Argv = []string{s.Exe}
		}
	} else {
		s.Exe = ResolvePath(c.ExePath(), c.ExeIno)
		s.Maps = mapsFromVMAs(c, s.Exe, s.Events)
		s.Status.Name = cstr(c.Comm[:])
		if s.Exe != "" {
			s.Argv = []string{s.Exe}
		}
	}

	var regs unix.PtraceRegs
	copy(unsafe.Slice((*uint64)(unsafe.Pointer(&regs)), len(c.Regs)), c.Regs[:])
	trig := ptrace.Thread{TID: int(c.Tid), Comm: cstr(c.Comm[:]), Regs: regs, RegsOK: true, Trigger: true, State: "crashing"}
	s.Threads = append(s.Threads, trig)
	if tids, err := proc.Tasks(pid); err == nil {
		for _, tid := range tids {
			if tid != int(c.Tid) {
				s.Threads = append(s.Threads, ptrace.Thread{TID: tid, Comm: proc.Comm(pid, tid), State: "exiting"})
			}
		}
	}

	mem := regions{parts: []region{
		{base: c.SP, data: c.Stack[:c.StackLen]},
		{base: regs.Rip, data: c.Code16[:]},
	}}
	if alive {
		mem.live = proc.Mem{Pid: via}
	}
	s.Mem = mem
	return s
}

func cstr(b []byte) string {
	if i := bytes.IndexByte(b, 0); i >= 0 {
		b = b[:i]
	}
	return string(b)
}

// mapsFromVMAs rebuilds a memory map from the kernel's capture. The kernel
// gives each file's name and inode, not its path; the path is recovered by
// looking for a file of that name and inode where the process opened or
// executed files, then in the usual library directories.
func mapsFromVMAs(c *bpfrec.Crash, exe string, evs []event.Event) proc.Maps {
	ResolvePaths(evs)
	var dirs []string
	seen := map[string]bool{}
	addDir := func(d string) {
		if d != "" && !seen[d] {
			seen[d] = true
			dirs = append(dirs, d)
		}
	}
	if exe != "" {
		addDir(filepath.Dir(exe))
	}
	for i := range evs {
		e := &evs[i]
		if p := string(e.Cap[0]); strings.HasPrefix(p, "/") && (e.Kind == event.Exec || (e.Kind == event.Syscall && !e.Failed())) {
			addDir(filepath.Dir(p))
		}
	}
	for _, d := range []string{"/usr/lib64", "/lib64", "/usr/lib", "/lib", "/usr/lib/x86_64-linux-gnu",
		"/lib/x86_64-linux-gnu", "/usr/local/lib", "/usr/bin", "/usr/sbin", "/usr/local/bin"} {
		addDir(d)
	}
	resolve := func(name string, ino uint64) string {
		for _, d := range dirs {
			p := filepath.Join(d, name)
			if st, err := os.Stat(p); err == nil {
				if sys, ok := st.Sys().(*syscall.Stat_t); ok && sys.Ino == ino {
					return p
				}
			}
		}
		return ""
	}
	var ms proc.Maps
	for _, v := range c.VMAs[:c.NVMA] {
		perms := []byte("---p") // VM_READ, VM_WRITE, VM_EXEC, VM_SHARED are bits 0-3
		for i, ch := range "rwxs" {
			if v.Flags&(1<<i) != 0 {
				perms[i] = byte(ch)
			}
		}
		m := proc.Mapping{Start: v.Start, End: v.End, Perms: string(perms), Offset: v.Pgoff * 4096, Inode: v.Ino}
		if name := cstr(v.Name[:]); name != "" {
			m.Path = resolve(name, v.Ino)
		} else if c.SP >= v.Start && c.SP < v.End {
			m.Path = "[stack]"
		}
		ms = append(ms, m)
	}
	return ms
}

// inodeOf returns a file's inode number, or 0.
func inodeOf(p string) uint64 {
	var st syscall.Stat_t
	if syscall.Stat(p, &st) != nil {
		return 0
	}
	return st.Ino
}

// mountPoints lists this system's mount points, longest first.
func mountPoints() []string {
	b, err := os.ReadFile("/proc/self/mountinfo")
	if err != nil {
		return nil
	}
	var mps []string
	for _, line := range strings.Split(string(b), "\n") {
		f := strings.Fields(line)
		if len(f) > 4 && f[4] != "/" {
			mps = append(mps, strings.ReplaceAll(f[4], "\\040", " "))
		}
	}
	sort.Slice(mps, func(i, j int) bool { return len(mps[i]) > len(mps[j]) })
	return mps
}

// ResolvePaths rewrites the eBPF recorder's exec paths, which are relative
// to the root of the file's mount ("/zxan/bin/app" for /home/zxan/bin/app
// on a separate /home mount), into real paths, checked by inode.
func ResolvePaths(evs []event.Event) {
	var mps []string
	for i := range evs {
		e := &evs[i]
		if e.Kind != event.Exec || e.Args[0] == 0 || len(e.Cap[0]) == 0 {
			continue
		}
		if mps == nil {
			mps = mountPoints()
		}
		e.Cap[0] = []byte(resolveIn(mps, string(e.Cap[0]), e.Args[0]))
	}
}

// ResolvePath turns a path relative to its mount's root into a real path,
// checked by inode; it returns the input if no mount matches.
func ResolvePath(p string, ino uint64) string {
	if p == "" || ino == 0 {
		return p
	}
	return resolveIn(mountPoints(), p, ino)
}

func resolveIn(mps []string, p string, ino uint64) string {
	if inodeOf(p) == ino {
		return p
	}
	for _, mp := range mps {
		if q := mp + p; inodeOf(q) == ino {
			return q
		}
	}
	return p
}
