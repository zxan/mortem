package main

import (
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"golang.org/x/sys/unix"

	"github.com/zxan/faultline/internal/bpfrec"
)

// cmdDoctor reports what faultline can do on this machine, and why not.
func cmdDoctor() error {
	color := isTTY(1) && os.Getenv("NO_COLOR") == ""
	mark := func(ok bool, warn bool) string {
		s, c := "✓", "32"
		if !ok {
			s, c = "✗", "31"
		}
		if warn {
			s, c = "!", "33"
		}
		if !color {
			return s
		}
		return "\x1b[" + c + "m" + s + "\x1b[0m"
	}
	line := func(ok, warn bool, what, detail string) {
		fmt.Printf("  %s %-26s %s\n", mark(ok, warn), what, detail)
	}
	read := func(p string) string {
		b, err := os.ReadFile(p)
		if err != nil {
			return ""
		}
		return strings.TrimSpace(string(b))
	}

	var u unix.Utsname
	unix.Uname(&u)
	fmt.Printf("faultline %s on Linux %s (%s)\n\n", version, cstring(u.Release[:]), runtime.GOARCH)
	if runtime.GOARCH != "amd64" {
		line(false, false, "architecture", "faultline supports x86-64 only (syscall tables, unwinder, decoder)")
	}

	fmt.Println("faultline run (ptrace recorder, no privileges needed)")
	var data unix.CapUserData
	hdr := unix.CapUserHeader{Version: unix.LINUX_CAPABILITY_VERSION_3}
	unix.Capget(&hdr, &data)
	line(unix.Prctl(unix.PR_GET_SECCOMP, 0, 0, 0, 0) == nil, false, "seccomp", "filters select which syscalls stop the tracer")
	scope := read("/proc/sys/kernel/yama/ptrace_scope")
	switch {
	case scope == "" || scope == "0":
		line(true, false, "ptrace", "run and attach work for your own processes")
	case scope == "1":
		line(true, true, "ptrace", "yama ptrace_scope=1: run works; attach needs root or CAP_SYS_PTRACE")
	default:
		line(false, false, "ptrace", "yama ptrace_scope="+scope+": attaching is restricted; run may also be blocked")
	}

	fmt.Println("\neBPF recorder (run/attach with near-zero overhead; watch)")
	btfOK := fileExists("/sys/kernel/btf/vmlinux")
	line(btfOK, false, "kernel BTF", map[bool]string{true: "/sys/kernel/btf/vmlinux present", false: "missing: the kernel was built without CONFIG_DEBUG_INFO_BTF"}[btfOK])
	privErr := bpfrec.Supported()
	if privErr != nil {
		line(false, false, "privileges", privErr.Error()+" (try: sudo faultline doctor)")
	} else {
		line(true, false, "privileges", "can load BPF programs")
		start := time.Now()
		r, err := bpfrec.Load(bpfrec.Options{Geometry: bpfrec.DefaultGeometry, Threads: 16})
		if err != nil {
			line(false, false, "recorder", err.Error())
		} else {
			r.Close()
			line(true, false, "recorder", fmt.Sprintf("loads and attaches in %s", time.Since(start).Round(time.Millisecond)))
		}
		start = time.Now()
		r, err = bpfrec.Load(bpfrec.Options{Geometry: bpfrec.DefaultGeometry, Threads: 16, WatchAll: true, Watch: &bpfrec.Watch{Signals: 1 << 11}})
		if err != nil {
			line(false, false, "crash capture (watch)", err.Error())
		} else {
			r.Close()
			line(true, false, "crash capture (watch)", fmt.Sprintf("loads in %s", time.Since(start).Round(time.Millisecond)))
		}
	}
	if lk := read("/sys/kernel/security/lockdown"); strings.Contains(lk, "[confidentiality]") {
		line(false, false, "lockdown", "confidentiality mode forbids BPF reads of kernel memory")
	} else if strings.Contains(lk, "[integrity]") {
		line(true, true, "lockdown", "integrity mode: fine for faultline")
	}
	cp := read("/proc/sys/kernel/core_pattern")
	if strings.HasPrefix(cp, "|") {
		line(true, false, "core dumps", "piped to "+strings.Fields(cp[1:])[0]+": crashed processes linger, so watch reads /proc too")
	} else {
		line(true, true, "core dumps", "core_pattern="+cp+": watch relies on what the kernel captured at the crash")
	}

	fmt.Println("\nSymbols")
	debugDirs := 0
	if ents, err := os.ReadDir("/usr/lib/debug/.build-id"); err == nil {
		debugDirs = len(ents)
	}
	line(debugDirs > 0, debugDirs == 0, "debuginfo packages", map[bool]string{true: "/usr/lib/debug/.build-id has entries",
		false: "none installed: library frames get symbol names but no source lines"}[debugDirs > 0])
	cache := os.Getenv("DEBUGINFOD_CACHE_PATH")
	if cache == "" {
		if d, err := os.UserCacheDir(); err == nil {
			cache = filepath.Join(d, "debuginfod_client")
		}
	}
	if fileExists(cache) {
		line(true, false, "debuginfod cache", cache+" (populated by gdb and others; faultline reads it, never fetches)")
	}
	return nil
}

func fileExists(p string) bool {
	_, err := os.Stat(p)
	return err == nil
}

func cstring(b []byte) string {
	for i, c := range b {
		if c == 0 {
			return string(b[:i])
		}
	}
	return string(b)
}
