// Package sys is faultline's knowledge of the Linux x86-64 syscall ABI: names,
// argument types, what payload to capture for each call, and how to print it.
//
// One table drives everything. The recorders (ptrace and eBPF) read the capture
// rules from it, the analyzer reads the argument kinds, and the formatter turns
// a recorded event back into strace-style text.
package sys

import (
	"fmt"
	"strconv"
	"strings"
)

// Arg is the type of one syscall argument, as far as decoding cares.
type Arg uint8

const (
	AHex Arg = iota // unknown or opaque: printed in hex
	AInt
	AUint
	ASize
	AOctal
	APtr
	AFd
	ADirFd // like AFd but AT_FDCWD is meaningful
	APid
	APath // NUL-terminated string, captured at entry
	AStr
	AArgv     // char *const[]: captured at entry
	ABufIn    // bytes read by the kernel; length in another arg
	ABufOut   // bytes written by the kernel; length is the return value
	AIovIn    // struct iovec[] read by the kernel; count in another arg
	AIovOut   // struct iovec[] written by the kernel; total is the return value
	ASockIn   // struct sockaddr read by the kernel; length in another arg
	ASockOut  // struct sockaddr written by the kernel; socklen_t* in another arg
	ATimespec // const struct timespec *
	AFdPair   // int[2] written by the kernel (pipe, socketpair)
	AStatus   // int* wait status written by the kernel
	AOpenFlags
	AAtFlags
	AProt
	AMapFlags
	ACloneFlags
	ASignal
	ASockDomain
	ASockType
	AFcntlCmd
	AWhence
	AAccess
	AFutexOp
	AEpollOp
	ASigHow
	AWaitOpts
	AMsgFlags
	APrctl
	AArchPrctl
)

// Ret is the type of a syscall's return value.
type Ret uint8

const (
	RInt Ret = iota
	RFd
	RSize
	RPtr
	RPid
	RVoid // never returns (exit, exit_group, successful execve)
	RHex
)

// CapKind says how to copy a payload out of the tracee.
type CapKind uint8

const (
	CapNone  CapKind = iota
	CapStr           // C string at Args[Arg]
	CapBuf           // Len bytes at Args[Arg]
	CapIov           // iovec array at Args[Arg], count Args[Len]; data concatenated
	CapSock          // sockaddr at Args[Arg]; length Args[Len], or *(socklen_t*)Args[Len] when LenPtr
	CapArgv          // NULL-terminated char*[] at Args[Arg]; strings joined with NUL
	CapFixed         // Fixed bytes at Args[Arg]
)

// LenRet in Capture.Len means "the length is the syscall's return value".
const LenRet = -1

// Capture is one payload-capture rule. Both recorders implement exactly these
// semantics; the eBPF recorder receives them through a map filled from Specs.
type Capture struct {
	Kind   CapKind
	Arg    int8  // argument holding the user pointer
	Len    int8  // argument holding the length, or LenRet
	Exit   bool  // copy at syscall exit (kernel wrote it) instead of entry
	LenPtr bool  // Args[Len] points at a socklen_t rather than holding the length
	Fixed  uint8 // byte count for CapFixed
}

// Spec describes one syscall.
type Spec struct {
	Nr   int
	Name string
	Args []Arg
	Ret  Ret
	Caps [2]Capture
	// Fold allows the recorders to merge consecutive identical calls (same
	// syscall, same first argument, same outcome) into one event with a count.
	Fold bool
	// Msg marks calls whose payload is a message when the fd is 0-2 (writes to
	// stdout/stderr); those are never folded so the last message survives.
	Msg bool
	// Known is false for syscalls that have a name but no curated signature.
	Known bool
}

// Max is one past the largest syscall number faultline knows.
const Max = len(amd64Names)

var specs [Max]Spec

// The signature table. Format: "arg arg ... : ret". Arguments with a payload
// take a parameter: in:N / iov:N / sock:N name the argument that holds the
// length or count, sockout:N names the socklen_t* argument.
var signatures = map[string]string{
	// file I/O
	"read": "fd out size : size", "write": "fd in:2 size : size",
	"pread64": "fd out size int : size", "pwrite64": "fd in:2 size int : size",
	"readv": "fd iovout:2 int : size", "writev": "fd iov:2 int : size",
	"preadv": "fd iovout:2 int int int : size", "pwritev": "fd iov:2 int int int : size",
	"preadv2": "fd iovout:2 int int int hex : size", "pwritev2": "fd iov:2 int int int hex : size",
	"open": "path oflags octal : fd", "openat": "dirfd path oflags octal : fd",
	"openat2": "dirfd path ptr size : fd", "creat": "path octal : fd",
	"close": "fd : int", "close_range": "uint uint hex : int",
	"lseek": "fd int whence : int", "dup": "fd : fd", "dup2": "fd fd : fd", "dup3": "fd fd oflags : fd",
	"fcntl": "fd fcntl hex : int", "ioctl": "fd hex ptr : int",
	"pipe": "fdpair : int", "pipe2": "fdpair oflags : int",
	"stat": "path ptr : int", "lstat": "path ptr : int", "fstat": "fd ptr : int",
	"newfstatat": "dirfd path ptr atflags : int", "statx": "dirfd path atflags hex ptr : int",
	"statfs": "path ptr : int", "fstatfs": "fd ptr : int",
	"access": "path access : int", "faccessat": "dirfd path access : int",
	"faccessat2": "dirfd path access atflags : int",
	"readlink":   "path out size : size", "readlinkat": "dirfd path out size : size",
	"getdents64": "fd ptr size : size", "getdents": "fd ptr size : size",
	"mkdir": "path octal : int", "mkdirat": "dirfd path octal : int",
	"rmdir": "path : int", "unlink": "path : int", "unlinkat": "dirfd path atflags : int",
	"rename": "path path : int", "renameat": "dirfd path dirfd path : int",
	"renameat2": "dirfd path dirfd path hex : int",
	"link":      "path path : int", "linkat": "dirfd path dirfd path atflags : int",
	"symlink": "path path : int", "symlinkat": "path dirfd path : int",
	"chmod": "path octal : int", "fchmod": "fd octal : int", "fchmodat": "dirfd path octal : int",
	"chown": "path int int : int", "fchown": "fd int int : int", "lchown": "path int int : int",
	"fchownat": "dirfd path int int atflags : int",
	"truncate": "path int : int", "ftruncate": "fd int : int",
	"fsync": "fd : int", "fdatasync": "fd : int", "sync": ": int", "syncfs": "fd : int",
	"chdir": "path : int", "fchdir": "fd : int", "getcwd": "out size : size", "chroot": "path : int",
	"mknod": "path octal hex : int", "mknodat": "dirfd path octal hex : int",
	"utimensat": "dirfd path ptr atflags : int", "umask": "octal : octal",
	"fallocate": "fd int int int : int", "flock": "fd int : int",
	"sendfile": "fd fd ptr size : size", "splice": "fd ptr fd ptr size hex : size",
	"copy_file_range": "fd ptr fd ptr size hex : size", "tee": "fd fd size hex : size",
	"memfd_create": "str hex : fd", "eventfd2": "uint hex : fd", "eventfd": "uint : fd",
	"timerfd_create": "int hex : fd", "timerfd_settime": "fd hex ptr ptr : int",
	"signalfd4": "fd ptr size hex : fd", "inotify_init1": "hex : fd",
	"inotify_add_watch": "fd path hex : int", "fanotify_init": "hex hex : fd",
	"getxattr": "path str ptr size : size", "lgetxattr": "path str ptr size : size",
	"fgetxattr": "fd str ptr size : size", "setxattr": "path str ptr size hex : int",
	"fsetxattr": "fd str ptr size hex : int", "listxattr": "path ptr size : size",
	"name_to_handle_at": "dirfd path ptr ptr atflags : int",
	"io_uring_setup":    "uint ptr : fd", "io_uring_enter": "fd uint uint hex ptr size : int",
	"io_uring_register": "fd uint ptr uint : int",
	"mount":             "str path str hex ptr : int", "umount2": "path hex : int",
	"pidfd_open": "pid hex : fd", "pidfd_send_signal": "fd signal ptr hex : int",
	"pidfd_getfd": "fd int hex : fd",

	// readiness
	"poll": "ptr uint int : int", "ppoll": "ptr uint timespec ptr size : int",
	"select": "int ptr ptr ptr ptr : int", "pselect6": "int ptr ptr ptr timespec ptr : int",
	"epoll_create1": "hex : fd", "epoll_create": "int : fd",
	"epoll_ctl": "fd epollop fd ptr : int", "epoll_wait": "fd ptr int int : int",
	"epoll_pwait": "fd ptr int int ptr size : int", "epoll_pwait2": "fd ptr int timespec ptr size : int",

	// memory
	"mmap": "ptr size prot mapflags fd hex : ptr", "munmap": "ptr size : int",
	"mprotect": "ptr size prot : int", "mremap": "ptr size size hex ptr : ptr",
	"brk": "ptr : ptr", "madvise": "ptr size int : int", "mlock": "ptr size : int",
	"munlock": "ptr size : int", "mlockall": "hex : int", "msync": "ptr size hex : int",
	"mincore": "ptr size ptr : int", "pkey_mprotect": "ptr size prot int : int",
	"membarrier": "int hex int : int", "process_vm_readv": "pid ptr uint ptr uint hex : size",

	// processes and threads
	"clone": "clone ptr ptr ptr hex : pid", "clone3": "ptr size : pid",
	"fork": ": pid", "vfork": ": pid",
	"execve": "path argv ptr : int", "execveat": "dirfd path argv ptr atflags : int",
	"exit": "int : void", "exit_group": "int : void",
	"wait4": "pid status waitopts ptr : pid", "waitid": "int pid ptr waitopts ptr : int",
	"kill": "pid signal : int", "tkill": "pid signal : int", "tgkill": "pid pid signal : int",
	"getpid": ": pid", "gettid": ": pid", "getppid": ": pid", "getpgid": "pid : pid",
	"getuid": ": int", "geteuid": ": int", "getgid": ": int", "getegid": ": int",
	"setuid": "int : int", "setgid": "int : int", "setsid": ": pid", "setpgid": "pid pid : int",
	"prctl": "prctl hex hex hex hex : int", "arch_prctl": "archprctl hex : int",
	"set_tid_address": "ptr : pid", "set_robust_list": "ptr size : int", "rseq": "ptr uint hex hex : int",
	"prlimit64": "pid int ptr ptr : int", "getrlimit": "int ptr : int", "setrlimit": "int ptr : int",
	"capget": "ptr ptr : int", "capset": "ptr ptr : int", "seccomp": "uint hex ptr : int",
	"ptrace": "int pid ptr ptr : hex", "unshare": "clone : int", "setns": "fd clone : int",
	"sched_setaffinity": "pid size ptr : int", "sched_getaffinity": "pid size ptr : int",
	"sched_yield": ": int", "getcpu": "ptr ptr ptr : int", "getrusage": "int ptr : int",
	"sysinfo": "ptr : int", "uname": "ptr : int", "getrandom": "ptr size hex : size",
	"personality": "hex : hex",

	// signals
	"rt_sigaction": "signal ptr ptr size : int", "rt_sigprocmask": "sighow ptr ptr size : int",
	"rt_sigreturn": ": void", "rt_sigtimedwait": "ptr ptr timespec size : int",
	"rt_sigqueueinfo": "pid signal ptr : int", "rt_tgsigqueueinfo": "pid pid signal ptr : int",
	"rt_sigsuspend": "ptr size : int", "rt_sigpending": "ptr size : int",
	"sigaltstack": "ptr ptr : int", "pause": ": int", "alarm": "uint : uint",

	// time
	"nanosleep": "timespec ptr : int", "clock_nanosleep": "int hex timespec ptr : int",
	"clock_gettime": "int ptr : int", "gettimeofday": "ptr ptr : int", "time": "ptr : int",
	"futex": "ptr futexop uint ptr ptr uint : int", "futex_waitv": "ptr uint hex ptr int : int",

	// network
	"socket": "sockdomain socktype int : fd", "socketpair": "sockdomain socktype int fdpair : int",
	"connect": "fd sock:2 int : int", "bind": "fd sock:2 int : int", "listen": "fd int : int",
	"accept": "fd sockout:2 ptr : fd", "accept4": "fd sockout:2 ptr oflags : fd",
	"sendto":   "fd in:2 size msgflags sock:5 int : size",
	"recvfrom": "fd out size msgflags sockout:5 ptr : size",
	"sendmsg":  "fd ptr msgflags : size", "recvmsg": "fd ptr msgflags : size",
	"sendmmsg": "fd ptr uint msgflags : int", "recvmmsg": "fd ptr uint msgflags timespec : int",
	"shutdown": "fd int : int", "getsockopt": "fd int int ptr ptr : int",
	"setsockopt":  "fd int int ptr int : int",
	"getsockname": "fd sockout:2 ptr : int", "getpeername": "fd sockout:2 ptr : int",
}

// Calls that never fold even though their first argument would allow it:
// each occurrence is a distinct, meaningful act.
var neverFold = map[string]bool{
	"exit": true, "exit_group": true, "kill": true, "tkill": true, "tgkill": true,
	"rt_sigqueueinfo": true, "rt_tgsigqueueinfo": true, "dup2": true, "dup3": true,
}

// Calls without an fd first argument that are still worth folding: hot,
// repetitive, and boring when repeated.
var extraFold = map[string]bool{
	"futex": true, "poll": true, "ppoll": true, "select": true, "pselect6": true,
	"nanosleep": true, "clock_nanosleep": true, "sched_yield": true, "getpid": true,
	"gettid": true, "getppid": true, "getuid": true, "geteuid": true, "getgid": true,
	"getegid": true, "rt_sigprocmask": true, "clock_gettime": true, "gettimeofday": true,
	"time": true, "getrandom": true, "sched_getaffinity": true, "getrusage": true,
	"madvise": true, "rseq": true,
}

var byName = map[string]int{}

var argTokens = map[string]Arg{
	"hex": AHex, "int": AInt, "uint": AUint, "size": ASize, "octal": AOctal, "ptr": APtr,
	"fd": AFd, "dirfd": ADirFd, "pid": APid, "path": APath, "str": AStr, "argv": AArgv,
	"out": ABufOut, "timespec": ATimespec, "fdpair": AFdPair, "status": AStatus,
	"oflags": AOpenFlags, "atflags": AAtFlags, "prot": AProt, "mapflags": AMapFlags,
	"clone": ACloneFlags, "signal": ASignal, "sockdomain": ASockDomain, "socktype": ASockType,
	"fcntl": AFcntlCmd, "whence": AWhence, "access": AAccess, "futexop": AFutexOp,
	"epollop": AEpollOp, "sighow": ASigHow, "waitopts": AWaitOpts, "msgflags": AMsgFlags,
	"prctl": APrctl, "archprctl": AArchPrctl,
}

var retTokens = map[string]Ret{
	"int": RInt, "fd": RFd, "size": RSize, "ptr": RPtr, "pid": RPid, "void": RVoid,
	"hex": RHex, "octal": RInt, "uint": RInt,
}

func init() {
	for nr, name := range amd64Names {
		if name == "" {
			continue
		}
		byName[name] = nr
		specs[nr] = Spec{Nr: nr, Name: name, Args: []Arg{AHex, AHex, AHex}}
	}
	for name, sig := range signatures {
		nr, ok := byName[name]
		if !ok {
			panic("sys: signature for unknown syscall " + name)
		}
		s, err := parse(nr, name, sig)
		if err != nil {
			panic(err)
		}
		specs[nr] = s
	}
}

func parse(nr int, name, sig string) (Spec, error) {
	// Parameters use ':' too ("in:2"), but the return type never has one, so
	// the last colon is the separator.
	i := strings.LastIndex(sig, ":")
	if i < 0 {
		return Spec{}, fmt.Errorf("sys: %s: missing ':'", name)
	}
	argPart, retPart := sig[:i], sig[i+1:]
	s := Spec{Nr: nr, Name: name, Known: true}
	r, ok := retTokens[strings.TrimSpace(retPart)]
	if !ok {
		return Spec{}, fmt.Errorf("sys: %s: bad return %q", name, retPart)
	}
	s.Ret = r
	ncap := 0
	addCap := func(c Capture) {
		if ncap < len(s.Caps) {
			s.Caps[ncap] = c
			ncap++
		}
	}
	for i, tok := range strings.Fields(argPart) {
		kind, param, _ := strings.Cut(tok, ":")
		n := int8(-2)
		if param != "" {
			v, err := strconv.Atoi(param)
			if err != nil {
				return Spec{}, fmt.Errorf("sys: %s: bad parameter in %q", name, tok)
			}
			n = int8(v)
		}
		a := int8(i)
		switch kind {
		case "in":
			s.Args = append(s.Args, ABufIn)
			addCap(Capture{Kind: CapBuf, Arg: a, Len: n})
			continue
		case "iov":
			s.Args = append(s.Args, AIovIn)
			addCap(Capture{Kind: CapIov, Arg: a, Len: n})
			continue
		case "iovout":
			s.Args = append(s.Args, AIovOut)
			addCap(Capture{Kind: CapIov, Arg: a, Len: n, Exit: true})
			continue
		case "sock":
			s.Args = append(s.Args, ASockIn)
			addCap(Capture{Kind: CapSock, Arg: a, Len: n})
			continue
		case "sockout":
			s.Args = append(s.Args, ASockOut)
			addCap(Capture{Kind: CapSock, Arg: a, Len: n, Exit: true, LenPtr: true})
			continue
		}
		t, ok := argTokens[kind]
		if !ok || param != "" {
			return Spec{}, fmt.Errorf("sys: %s: bad argument %q", name, tok)
		}
		s.Args = append(s.Args, t)
		switch t {
		case APath, AStr:
			addCap(Capture{Kind: CapStr, Arg: a})
		case AArgv:
			addCap(Capture{Kind: CapArgv, Arg: a})
		case ABufOut:
			addCap(Capture{Kind: CapBuf, Arg: a, Len: LenRet, Exit: true})
		case ATimespec:
			addCap(Capture{Kind: CapFixed, Arg: a, Fixed: 16})
		case AFdPair:
			addCap(Capture{Kind: CapFixed, Arg: a, Fixed: 8, Exit: true})
		case AStatus:
			addCap(Capture{Kind: CapFixed, Arg: a, Fixed: 4, Exit: true})
		}
	}
	first := AHex
	if len(s.Args) > 0 {
		first = s.Args[0]
	}
	hasStr := false
	for _, c := range s.Caps {
		hasStr = hasStr || c.Kind == CapStr || c.Kind == CapArgv || c.Kind == CapSock
	}
	s.Fold = !neverFold[name] && !hasStr && (first == AFd || extraFold[name])
	s.Msg = name == "write" || name == "writev" || name == "pwrite64" || name == "sendto"
	return s, nil
}

// Lookup returns the spec for syscall nr. Unknown numbers get a synthetic spec.
func Lookup(nr int) *Spec {
	if nr >= 0 && nr < Max && specs[nr].Name != "" {
		return &specs[nr]
	}
	return &Spec{Nr: nr, Name: "syscall_" + strconv.Itoa(nr), Args: []Arg{AHex, AHex, AHex}}
}

// Number returns the syscall number for name, or -1.
func Number(name string) int {
	if nr, ok := byName[name]; ok {
		return nr
	}
	return -1
}

// Name returns the syscall's name.
func Name(nr int) string { return Lookup(nr).Name }

// IsError reports whether a raw return value encodes -errno. The kernel
// reserves [-4095, -1] for errors, which is what makes mmap's pointer
// results unambiguous.
func IsError(ret int64) bool { return ret < 0 && ret >= -4095 }

// CanFold reports whether event b may be merged into the preceding event a of
// the same thread. Both recorders apply exactly this rule.
func CanFold(nr int, a0, b0 uint64, aRet, bRet int64) bool {
	s := Lookup(nr)
	if !s.Fold || a0 != b0 {
		return false
	}
	if s.Msg && int32(a0) >= 0 && int32(a0) <= 2 {
		return false
	}
	if IsError(aRet) || IsError(bRet) {
		return aRet == bRet
	}
	return true
}

// All returns every named syscall spec, ordered by number.
func All() []*Spec {
	var out []*Spec
	for i := range specs {
		if specs[i].Name != "" {
			out = append(out, &specs[i])
		}
	}
	return out
}
