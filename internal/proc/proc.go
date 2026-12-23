// Package proc reads process state from /proc and process memory.
package proc

import (
	"bufio"
	"bytes"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"

	"golang.org/x/sys/unix"
)

// Mapping is one line of /proc/pid/maps.
type Mapping struct {
	Start, End uint64
	Perms      string // "r-xp"
	Offset     uint64
	Dev        string
	Inode      uint64
	Path       string // file path, or [heap], [stack], [vdso], "" for anonymous
}

func (m *Mapping) Readable() bool   { return len(m.Perms) > 0 && m.Perms[0] == 'r' }
func (m *Mapping) Writable() bool   { return len(m.Perms) > 1 && m.Perms[1] == 'w' }
func (m *Mapping) Executable() bool { return len(m.Perms) > 2 && m.Perms[2] == 'x' }

// File reports whether the mapping is backed by a regular file.
func (m *Mapping) File() bool { return strings.HasPrefix(m.Path, "/") }

// Contains reports whether addr falls inside the mapping.
func (m *Mapping) Contains(addr uint64) bool { return addr >= m.Start && addr < m.End }

// Maps is a sorted list of mappings.
type Maps []Mapping

// Find returns the mapping containing addr, or nil.
func (ms Maps) Find(addr uint64) *Mapping {
	i := sort.Search(len(ms), func(i int) bool { return ms[i].End > addr })
	if i < len(ms) && ms[i].Contains(addr) {
		return &ms[i]
	}
	return nil
}

// ReadMaps parses /proc/pid/maps.
func ReadMaps(pid int) (Maps, error) {
	b, err := os.ReadFile(fmt.Sprintf("/proc/%d/maps", pid))
	if err != nil {
		return nil, err
	}
	return ParseMaps(b)
}

// ParseMaps parses the text format of /proc/pid/maps.
func ParseMaps(b []byte) (Maps, error) {
	var ms Maps
	sc := bufio.NewScanner(bytes.NewReader(b))
	sc.Buffer(make([]byte, 0, 64*1024), 1<<20)
	for sc.Scan() {
		line := sc.Text()
		f := strings.Fields(line)
		if len(f) < 5 {
			continue
		}
		var m Mapping
		lo, hi, ok := strings.Cut(f[0], "-")
		if !ok {
			return nil, fmt.Errorf("proc: bad maps line %q", line)
		}
		m.Start, _ = strconv.ParseUint(lo, 16, 64)
		m.End, _ = strconv.ParseUint(hi, 16, 64)
		m.Perms = f[1]
		m.Offset, _ = strconv.ParseUint(f[2], 16, 64)
		m.Dev = f[3]
		m.Inode, _ = strconv.ParseUint(f[4], 10, 64)
		if len(f) > 5 {
			// Paths may contain spaces: take everything after the inode column.
			idx := strings.Index(line, f[4]) + len(f[4])
			m.Path = strings.TrimSpace(line[idx:])
		}
		ms = append(ms, m)
	}
	return ms, sc.Err()
}

// Status holds the fields of /proc/pid/status faultline uses.
type Status struct {
	Name           string
	State          string
	Tgid, PPid     int
	UID            int
	SigBlk, SigIgn uint64
	SigCgt         uint64
}

// ReadStatus parses /proc/pid/status (or /proc/pid/task/tid/status).
func ReadStatus(path string) (Status, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return Status{}, err
	}
	var s Status
	for _, line := range strings.Split(string(b), "\n") {
		k, v, ok := strings.Cut(line, ":")
		if !ok {
			continue
		}
		v = strings.TrimSpace(v)
		switch k {
		case "Name":
			s.Name = v
		case "State":
			s.State = v
		case "Tgid":
			s.Tgid, _ = strconv.Atoi(v)
		case "PPid":
			s.PPid, _ = strconv.Atoi(v)
		case "Uid":
			s.UID, _ = strconv.Atoi(strings.Fields(v)[0])
		case "SigBlk":
			s.SigBlk, _ = strconv.ParseUint(v, 16, 64)
		case "SigIgn":
			s.SigIgn, _ = strconv.ParseUint(v, 16, 64)
		case "SigCgt":
			s.SigCgt, _ = strconv.ParseUint(v, 16, 64)
		}
	}
	return s, nil
}

// Handled reports whether the process has a handler installed for sig.
func (s Status) Handled(sig int) bool { return s.SigCgt&(1<<(sig-1)) != 0 }

// Ignored reports whether sig is set to SIG_IGN.
func (s Status) Ignored(sig int) bool { return s.SigIgn&(1<<(sig-1)) != 0 }

// Tasks lists the thread IDs of a process.
func Tasks(pid int) ([]int, error) {
	ents, err := os.ReadDir(fmt.Sprintf("/proc/%d/task", pid))
	if err != nil {
		return nil, err
	}
	var tids []int
	for _, e := range ents {
		if tid, err := strconv.Atoi(e.Name()); err == nil {
			tids = append(tids, tid)
		}
	}
	sort.Ints(tids)
	return tids, nil
}

// Comm returns a thread's name.
func Comm(pid, tid int) string {
	b, _ := os.ReadFile(fmt.Sprintf("/proc/%d/task/%d/comm", pid, tid))
	return strings.TrimSpace(string(b))
}

// Cmdline returns argv.
func Cmdline(pid int) []string {
	b, _ := os.ReadFile(fmt.Sprintf("/proc/%d/cmdline", pid))
	b = bytes.TrimRight(b, "\x00")
	if len(b) == 0 {
		return nil
	}
	return strings.Split(string(b), "\x00")
}

// Link reads a /proc symlink such as exe or cwd.
func Link(pid int, name string) string {
	s, _ := os.Readlink(fmt.Sprintf("/proc/%d/%s", pid, name))
	return s
}

// FD is one open file descriptor.
type FD struct {
	Num    int    `json:"fd"`
	Target string `json:"target"`          // readlink of /proc/pid/fd/N
	Pos    int64  `json:"pos,omitempty"`   // file offset
	Flags  string `json:"flags,omitempty"` // open flags, octal as in fdinfo
}

// FDs lists open file descriptors.
func FDs(pid int) []FD {
	dir := fmt.Sprintf("/proc/%d/fd", pid)
	ents, err := os.ReadDir(dir)
	if err != nil {
		return nil
	}
	var out []FD
	for _, e := range ents {
		n, err := strconv.Atoi(e.Name())
		if err != nil {
			continue
		}
		fd := FD{Num: n}
		fd.Target, _ = os.Readlink(filepath.Join(dir, e.Name()))
		if info, err := os.ReadFile(fmt.Sprintf("/proc/%d/fdinfo/%d", pid, n)); err == nil {
			for _, line := range strings.Split(string(info), "\n") {
				k, v, _ := strings.Cut(line, ":")
				v = strings.TrimSpace(v)
				switch k {
				case "pos":
					fd.Pos, _ = strconv.ParseInt(v, 10, 64)
				case "flags":
					fd.Flags = v
				}
			}
		}
		out = append(out, fd)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Num < out[j].Num })
	return out
}

// Reader is a source of process memory.
type Reader interface {
	ReadAt(p []byte, off int64) (int, error)
}

// Mem reads another process's memory.
type Mem struct{ Pid int }

// ReadAt copies len(p) bytes from the process at addr. It uses
// process_vm_readv and falls back to /proc/pid/mem, which also works for
// pages process_vm_readv refuses (e.g. PROT_NONE guard pages are refused by both).
func (m Mem) ReadAt(p []byte, addr int64) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	local := []unix.Iovec{{Base: &p[0], Len: uint64(len(p))}}
	remote := []unix.RemoteIovec{{Base: uintptr(addr), Len: len(p)}}
	n, err := unix.ProcessVMReadv(m.Pid, local, remote, 0)
	if err == nil && n == len(p) {
		return n, nil
	}
	if n < 0 {
		n = 0 // the raw syscall's -1
	}
	f, ferr := os.Open(fmt.Sprintf("/proc/%d/mem", m.Pid))
	if ferr != nil {
		if err == nil {
			err = ferr
		}
		return n, err
	}
	defer f.Close()
	got, err := f.ReadAt(p, addr)
	if got < 0 {
		got = 0
	}
	return got, err
}

// CString reads a NUL-terminated string of at most max bytes. trunc reports
// that no terminator was found within max.
func CString(m Reader, addr uint64, max int) (s []byte, trunc bool, err error) {
	buf := make([]byte, max)
	n := 0
	// Read in page-bounded chunks so a string near the end of a mapping is
	// not lost to a failed read of the following unmapped page.
	for n < max {
		chunk := 4096 - int((addr+uint64(n))&4095)
		if chunk > max-n {
			chunk = max - n
		}
		got, rerr := m.ReadAt(buf[n:n+chunk], int64(addr)+int64(n))
		if i := bytes.IndexByte(buf[n:n+got], 0); i >= 0 {
			return buf[:n+i], false, nil
		}
		n += got
		if rerr != nil || got < chunk {
			if n == 0 {
				return nil, false, rerr
			}
			return buf[:n], true, nil
		}
	}
	return buf[:n], true, nil
}
