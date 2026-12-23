package sys

import (
	"encoding/binary"
	"fmt"
	"net/netip"
	"strconv"
	"strings"

	"golang.org/x/sys/unix"
)

// Payload is a captured argument payload. Trunc means the tracee's data was
// longer than what was kept; Fault means the copy failed (bad pointer).
type Payload struct {
	Data  []byte
	Trunc bool
	Fault bool
}

// FormatArgs renders a call's arguments strace-style. caps holds the payloads
// captured for s.Caps, in the same order.
func FormatArgs(s *Spec, args [6]uint64, caps [2]Payload) []string {
	out := make([]string, 0, len(s.Args))
	ci := 0
	for i, k := range s.Args {
		var p *Payload
		if ci < len(s.Caps) && s.Caps[ci].Kind != CapNone && int(s.Caps[ci].Arg) == i {
			p = &caps[ci]
			ci++
		}
		out = append(out, formatArg(k, args[i], p))
	}
	return out
}

func formatArg(k Arg, v uint64, p *Payload) string {
	if p != nil && (p.Data != nil || p.Fault) {
		return formatPayload(k, v, p)
	}
	switch k {
	case AInt:
		return strconv.FormatInt(int64(v), 10)
	case AUint, ASize:
		return strconv.FormatUint(v, 10)
	case AOctal:
		return "0" + strconv.FormatUint(v, 8)
	case AFd:
		return strconv.FormatInt(int64(int32(v)), 10)
	case ADirFd:
		if int32(v) == unix.AT_FDCWD {
			return "AT_FDCWD"
		}
		return strconv.FormatInt(int64(int32(v)), 10)
	case APid:
		return strconv.FormatInt(int64(int32(v)), 10)
	case AOpenFlags:
		return openFlags(v)
	case AAtFlags:
		return bits(v, atFlags)
	case AProt:
		if v == 0 {
			return "PROT_NONE"
		}
		return bits(v, protFlags)
	case AMapFlags:
		return mapFlags(v)
	case ACloneFlags:
		return cloneFlags(v)
	case ASignal:
		return SignalName(int(v))
	case ASockDomain:
		return enum(v, sockDomains)
	case ASockType:
		return enum(v&0xf, sockTypes) + bitsRest(v&^0xf, sockTypeFlags)
	case AFcntlCmd:
		return enum(v, fcntlCmds)
	case AWhence:
		return enum(v, whences)
	case AAccess:
		if v == 0 {
			return "F_OK"
		}
		return bits(v, accessModes)
	case AFutexOp:
		return enum(v&0x7f, futexOps) + bitsRest(v&^0x7f, futexFlags)
	case AEpollOp:
		return enum(v, epollOps)
	case ASigHow:
		return enum(v, sigHows)
	case AWaitOpts:
		if v == 0 {
			return "0"
		}
		return bits(v, waitOpts)
	case AMsgFlags:
		if v == 0 {
			return "0"
		}
		return bits(v, msgFlags)
	case APrctl:
		return enum(v, prctlOps)
	case AArchPrctl:
		return enum(v, archPrctlOps)
	case APtr, APath, AStr, AArgv, ABufIn, ABufOut, AIovIn, AIovOut, ASockIn, ASockOut,
		ATimespec, AFdPair, AStatus:
		if v == 0 {
			return "NULL"
		}
		return "0x" + strconv.FormatUint(v, 16)
	}
	return "0x" + strconv.FormatUint(v, 16)
}

func formatPayload(k Arg, v uint64, p *Payload) string {
	if p.Fault {
		if v == 0 {
			return "NULL"
		}
		return fmt.Sprintf("0x%x <unreadable>", v)
	}
	switch k {
	case ASockIn, ASockOut:
		return FormatSockaddr(p.Data)
	case AArgv:
		parts := strings.Split(strings.TrimSuffix(string(p.Data), "\x00"), "\x00")
		q := make([]string, len(parts))
		for i, s := range parts {
			q[i] = Quote([]byte(s), false)
		}
		if p.Trunc {
			q = append(q, "...")
		}
		return "[" + strings.Join(q, ", ") + "]"
	case ATimespec:
		if len(p.Data) == 16 {
			sec := int64(binary.LittleEndian.Uint64(p.Data))
			ns := int64(binary.LittleEndian.Uint64(p.Data[8:]))
			return fmt.Sprintf("{%d.%09ds}", sec, ns)
		}
	case AFdPair:
		if len(p.Data) == 8 {
			return fmt.Sprintf("[%d, %d]", int32(binary.LittleEndian.Uint32(p.Data)),
				int32(binary.LittleEndian.Uint32(p.Data[4:])))
		}
	case AStatus:
		if len(p.Data) == 4 {
			return "[" + WaitStatus(binary.LittleEndian.Uint32(p.Data)) + "]"
		}
	}
	return Quote(p.Data, p.Trunc)
}

// Kernel-internal restart codes (include/linux/errno.h). A syscall interrupted
// by a signal returns one of these to the kernel's exit path, which restarts
// the call; userspace never sees them, but tracers do.
var restartNames = map[int64]string{512: "ERESTARTSYS", 513: "ERESTARTNOINTR",
	514: "ERESTARTNOHAND", 515: "ENOIOCTLCMD", 516: "ERESTART_RESTARTBLOCK"}

// Restarted reports whether ret is a kernel-internal "interrupted, will
// restart" code rather than a real result.
func Restarted(ret int64) bool { return ret <= -512 && ret >= -516 }

// FormatRet renders a return value.
func FormatRet(s *Spec, ret int64) string {
	if Restarted(ret) {
		return "? " + restartNames[-ret] + " (interrupted by a signal, restarted)"
	}
	if IsError(ret) {
		e := unix.Errno(-ret)
		name := unix.ErrnoName(e)
		if name == "" {
			name = "E" + strconv.FormatInt(-ret, 10)
		}
		return fmt.Sprintf("-1 %s (%s)", name, e.Error())
	}
	switch s.Ret {
	case RPtr, RHex:
		return "0x" + strconv.FormatUint(uint64(ret), 16)
	case RVoid:
		return "?"
	}
	return strconv.FormatInt(ret, 10)
}

// ErrnoName returns "ENOENT" for -2, or "" if ret is not an error.
func ErrnoName(ret int64) string {
	if !IsError(ret) {
		return ""
	}
	if n, ok := restartNames[-ret]; ok {
		return n
	}
	if n := unix.ErrnoName(unix.Errno(-ret)); n != "" {
		return n
	}
	return "E" + strconv.FormatInt(-ret, 10)
}

// Quote renders bytes as a C-style string literal. Mostly-binary data is
// cut to its first bytes: a page of escapes helps nobody.
func Quote(b []byte, trunc bool) string {
	if len(b) > 24 {
		bin := 0
		for _, c := range b {
			if (c < 0x20 && c != '\n' && c != '\t' && c != '\r') || c >= 0x7f {
				bin++
			}
		}
		if bin*4 > len(b) {
			b, trunc = b[:16], true
		}
	}
	var sb strings.Builder
	sb.WriteByte('"')
	for _, c := range b {
		switch {
		case c == '"' || c == '\\':
			sb.WriteByte('\\')
			sb.WriteByte(c)
		case c == '\n':
			sb.WriteString(`\n`)
		case c == '\t':
			sb.WriteString(`\t`)
		case c == '\r':
			sb.WriteString(`\r`)
		case c == 0:
			sb.WriteString(`\0`)
		case c < 0x20 || c >= 0x7f:
			fmt.Fprintf(&sb, `\x%02x`, c)
		default:
			sb.WriteByte(c)
		}
	}
	sb.WriteByte('"')
	if trunc {
		sb.WriteString("...")
	}
	return sb.String()
}

// FormatSockaddr decodes a struct sockaddr.
func FormatSockaddr(b []byte) string {
	if len(b) < 2 {
		return "{}"
	}
	fam := binary.LittleEndian.Uint16(b)
	switch fam {
	case unix.AF_INET:
		if len(b) >= 8 {
			port := binary.BigEndian.Uint16(b[2:])
			addr := netip.AddrFrom4([4]byte(b[4:8]))
			return fmt.Sprintf("{AF_INET, %s}", netip.AddrPortFrom(addr, port))
		}
	case unix.AF_INET6:
		if len(b) >= 24 {
			port := binary.BigEndian.Uint16(b[2:])
			addr := netip.AddrFrom16([16]byte(b[8:24]))
			return fmt.Sprintf("{AF_INET6, %s}", netip.AddrPortFrom(addr, port))
		}
	case unix.AF_UNIX:
		path := b[2:]
		if len(path) == 0 {
			return "{AF_UNIX, unnamed}"
		}
		if path[0] == 0 { // abstract namespace
			return "{AF_UNIX, " + Quote(append([]byte("@"), trimNul(path[1:])...), false) + "}"
		}
		return "{AF_UNIX, " + Quote(trimNul(path), false) + "}"
	case unix.AF_NETLINK:
		if len(b) >= 12 {
			return fmt.Sprintf("{AF_NETLINK, pid=%d, groups=%#x}",
				binary.LittleEndian.Uint32(b[4:]), binary.LittleEndian.Uint32(b[8:]))
		}
	}
	return fmt.Sprintf("{%s}", enum(uint64(fam), sockDomains))
}

func trimNul(b []byte) []byte {
	for i, c := range b {
		if c == 0 {
			return b[:i]
		}
	}
	return b
}

// WaitStatus decodes a wait(2) status word.
func WaitStatus(st uint32) string {
	ws := unix.WaitStatus(st)
	switch {
	case ws.Exited():
		return fmt.Sprintf("WIFEXITED(s) && WEXITSTATUS(s) == %d", ws.ExitStatus())
	case ws.Signaled():
		s := "WIFSIGNALED(s) && WTERMSIG(s) == " + SignalName(int(ws.Signal()))
		if ws.CoreDump() {
			s += " && WCOREDUMP(s)"
		}
		return s
	case ws.Stopped():
		return "WIFSTOPPED(s) && WSTOPSIG(s) == " + SignalName(int(ws.StopSignal()))
	}
	return fmt.Sprintf("%#x", st)
}

// ---------------------------------------------------------------- tables

type flag struct {
	v    uint64
	name string
}

func bits(v uint64, table []flag) string {
	var parts []string
	for _, f := range table {
		if f.v != 0 && v&f.v == f.v {
			parts = append(parts, f.name)
			v &^= f.v
		}
	}
	if v != 0 || len(parts) == 0 {
		parts = append(parts, "0x"+strconv.FormatUint(v, 16))
	}
	return strings.Join(parts, "|")
}

func bitsRest(v uint64, table []flag) string {
	if v == 0 {
		return ""
	}
	return "|" + bits(v, table)
}

func enum(v uint64, table []flag) string {
	for _, f := range table {
		if f.v == v {
			return f.name
		}
	}
	return strconv.FormatInt(int64(v), 10)
}

func openFlags(v uint64) string {
	acc := [...]string{"O_RDONLY", "O_WRONLY", "O_RDWR", "O_ACCMODE"}[v&unix.O_ACCMODE]
	rest := v &^ unix.O_ACCMODE
	if rest&unix.O_TMPFILE == unix.O_TMPFILE {
		acc += "|O_TMPFILE"
		rest &^= unix.O_TMPFILE
	}
	if rest&unix.O_SYNC == unix.O_SYNC {
		acc += "|O_SYNC"
		rest &^= unix.O_SYNC
	}
	return acc + bitsRest(rest, openFlagTable)
}

func mapFlags(v uint64) string {
	typ := enum(v&0xf, []flag{{1, "MAP_SHARED"}, {2, "MAP_PRIVATE"}, {3, "MAP_SHARED_VALIDATE"}})
	return typ + bitsRest(v&^0xf, mapFlagTable)
}

func cloneFlags(v uint64) string {
	sig := v & 0xff
	s := bits(v&^0xff, cloneFlagTable)
	if v&^0xff == 0 {
		s = ""
	}
	if sig != 0 {
		if s != "" {
			s += "|"
		}
		s += SignalName(int(sig))
	}
	if s == "" {
		return "0"
	}
	return s
}

var openFlagTable = []flag{
	{unix.O_CREAT, "O_CREAT"}, {unix.O_EXCL, "O_EXCL"}, {unix.O_NOCTTY, "O_NOCTTY"},
	{unix.O_TRUNC, "O_TRUNC"}, {unix.O_APPEND, "O_APPEND"}, {unix.O_NONBLOCK, "O_NONBLOCK"},
	{unix.O_DSYNC, "O_DSYNC"}, {unix.O_ASYNC, "O_ASYNC"}, {unix.O_DIRECT, "O_DIRECT"},
	{0o100000, "O_LARGEFILE"}, {unix.O_DIRECTORY, "O_DIRECTORY"}, {unix.O_NOFOLLOW, "O_NOFOLLOW"},
	{unix.O_NOATIME, "O_NOATIME"}, {unix.O_CLOEXEC, "O_CLOEXEC"}, {unix.O_PATH, "O_PATH"},
}

var atFlags = []flag{
	{unix.AT_SYMLINK_NOFOLLOW, "AT_SYMLINK_NOFOLLOW"}, {unix.AT_REMOVEDIR, "AT_REMOVEDIR"},
	{unix.AT_SYMLINK_FOLLOW, "AT_SYMLINK_FOLLOW"}, {unix.AT_NO_AUTOMOUNT, "AT_NO_AUTOMOUNT"},
	{unix.AT_EMPTY_PATH, "AT_EMPTY_PATH"}, {unix.AT_STATX_FORCE_SYNC, "AT_STATX_FORCE_SYNC"},
	{unix.AT_STATX_DONT_SYNC, "AT_STATX_DONT_SYNC"},
}

var protFlags = []flag{
	{unix.PROT_READ, "PROT_READ"}, {unix.PROT_WRITE, "PROT_WRITE"}, {unix.PROT_EXEC, "PROT_EXEC"},
	{unix.PROT_GROWSDOWN, "PROT_GROWSDOWN"}, {unix.PROT_GROWSUP, "PROT_GROWSUP"},
}

var mapFlagTable = []flag{
	{unix.MAP_FIXED, "MAP_FIXED"}, {unix.MAP_ANONYMOUS, "MAP_ANONYMOUS"}, {unix.MAP_32BIT, "MAP_32BIT"},
	{unix.MAP_GROWSDOWN, "MAP_GROWSDOWN"}, {unix.MAP_DENYWRITE, "MAP_DENYWRITE"},
	{unix.MAP_EXECUTABLE, "MAP_EXECUTABLE"}, {unix.MAP_LOCKED, "MAP_LOCKED"},
	{unix.MAP_NORESERVE, "MAP_NORESERVE"}, {unix.MAP_POPULATE, "MAP_POPULATE"},
	{unix.MAP_NONBLOCK, "MAP_NONBLOCK"}, {unix.MAP_STACK, "MAP_STACK"}, {unix.MAP_HUGETLB, "MAP_HUGETLB"},
	{unix.MAP_SYNC, "MAP_SYNC"}, {unix.MAP_FIXED_NOREPLACE, "MAP_FIXED_NOREPLACE"},
}

var cloneFlagTable = []flag{
	{unix.CLONE_VM, "CLONE_VM"}, {unix.CLONE_FS, "CLONE_FS"}, {unix.CLONE_FILES, "CLONE_FILES"},
	{unix.CLONE_SIGHAND, "CLONE_SIGHAND"}, {unix.CLONE_PIDFD, "CLONE_PIDFD"},
	{unix.CLONE_PTRACE, "CLONE_PTRACE"}, {unix.CLONE_VFORK, "CLONE_VFORK"},
	{unix.CLONE_PARENT, "CLONE_PARENT"}, {unix.CLONE_THREAD, "CLONE_THREAD"},
	{unix.CLONE_NEWNS, "CLONE_NEWNS"}, {unix.CLONE_SYSVSEM, "CLONE_SYSVSEM"},
	{unix.CLONE_SETTLS, "CLONE_SETTLS"}, {unix.CLONE_PARENT_SETTID, "CLONE_PARENT_SETTID"},
	{unix.CLONE_CHILD_CLEARTID, "CLONE_CHILD_CLEARTID"}, {unix.CLONE_DETACHED, "CLONE_DETACHED"},
	{unix.CLONE_UNTRACED, "CLONE_UNTRACED"}, {unix.CLONE_CHILD_SETTID, "CLONE_CHILD_SETTID"},
	{unix.CLONE_NEWCGROUP, "CLONE_NEWCGROUP"}, {unix.CLONE_NEWUTS, "CLONE_NEWUTS"},
	{unix.CLONE_NEWIPC, "CLONE_NEWIPC"}, {unix.CLONE_NEWUSER, "CLONE_NEWUSER"},
	{unix.CLONE_NEWPID, "CLONE_NEWPID"}, {unix.CLONE_NEWNET, "CLONE_NEWNET"}, {unix.CLONE_IO, "CLONE_IO"},
}

var sockDomains = []flag{
	{unix.AF_UNSPEC, "AF_UNSPEC"}, {unix.AF_UNIX, "AF_UNIX"}, {unix.AF_INET, "AF_INET"},
	{unix.AF_INET6, "AF_INET6"}, {unix.AF_NETLINK, "AF_NETLINK"}, {unix.AF_PACKET, "AF_PACKET"},
	{unix.AF_BLUETOOTH, "AF_BLUETOOTH"}, {unix.AF_ALG, "AF_ALG"}, {unix.AF_VSOCK, "AF_VSOCK"},
	{unix.AF_XDP, "AF_XDP"},
}

var sockTypes = []flag{
	{unix.SOCK_STREAM, "SOCK_STREAM"}, {unix.SOCK_DGRAM, "SOCK_DGRAM"}, {unix.SOCK_RAW, "SOCK_RAW"},
	{unix.SOCK_RDM, "SOCK_RDM"}, {unix.SOCK_SEQPACKET, "SOCK_SEQPACKET"}, {unix.SOCK_PACKET, "SOCK_PACKET"},
}

var sockTypeFlags = []flag{{unix.SOCK_NONBLOCK, "SOCK_NONBLOCK"}, {unix.SOCK_CLOEXEC, "SOCK_CLOEXEC"}}

var fcntlCmds = []flag{
	{unix.F_DUPFD, "F_DUPFD"}, {unix.F_GETFD, "F_GETFD"}, {unix.F_SETFD, "F_SETFD"},
	{unix.F_GETFL, "F_GETFL"}, {unix.F_SETFL, "F_SETFL"}, {unix.F_GETLK, "F_GETLK"},
	{unix.F_SETLK, "F_SETLK"}, {unix.F_SETLKW, "F_SETLKW"}, {unix.F_SETOWN, "F_SETOWN"},
	{unix.F_GETOWN, "F_GETOWN"}, {unix.F_OFD_GETLK, "F_OFD_GETLK"}, {unix.F_OFD_SETLK, "F_OFD_SETLK"},
	{unix.F_OFD_SETLKW, "F_OFD_SETLKW"}, {unix.F_SETLEASE, "F_SETLEASE"},
	{unix.F_GETLEASE, "F_GETLEASE"}, {unix.F_NOTIFY, "F_NOTIFY"},
	{unix.F_DUPFD_CLOEXEC, "F_DUPFD_CLOEXEC"}, {unix.F_SETPIPE_SZ, "F_SETPIPE_SZ"},
	{unix.F_GETPIPE_SZ, "F_GETPIPE_SZ"}, {unix.F_ADD_SEALS, "F_ADD_SEALS"}, {unix.F_GET_SEALS, "F_GET_SEALS"},
}

var whences = []flag{{0, "SEEK_SET"}, {1, "SEEK_CUR"}, {2, "SEEK_END"}, {3, "SEEK_DATA"}, {4, "SEEK_HOLE"}}

var accessModes = []flag{{unix.R_OK, "R_OK"}, {unix.W_OK, "W_OK"}, {unix.X_OK, "X_OK"}}

var futexOps = []flag{
	{0, "FUTEX_WAIT"}, {1, "FUTEX_WAKE"}, {2, "FUTEX_FD"}, {3, "FUTEX_REQUEUE"},
	{4, "FUTEX_CMP_REQUEUE"}, {5, "FUTEX_WAKE_OP"}, {6, "FUTEX_LOCK_PI"}, {7, "FUTEX_UNLOCK_PI"},
	{8, "FUTEX_TRYLOCK_PI"}, {9, "FUTEX_WAIT_BITSET"}, {10, "FUTEX_WAKE_BITSET"},
	{11, "FUTEX_WAIT_REQUEUE_PI"}, {12, "FUTEX_CMP_REQUEUE_PI"}, {13, "FUTEX_LOCK_PI2"},
}

var futexFlags = []flag{{128, "FUTEX_PRIVATE_FLAG"}, {256, "FUTEX_CLOCK_REALTIME"}}

var epollOps = []flag{{1, "EPOLL_CTL_ADD"}, {2, "EPOLL_CTL_DEL"}, {3, "EPOLL_CTL_MOD"}}

var sigHows = []flag{{0, "SIG_BLOCK"}, {1, "SIG_UNBLOCK"}, {2, "SIG_SETMASK"}}

var waitOpts = []flag{
	{unix.WNOHANG, "WNOHANG"}, {unix.WUNTRACED, "WUNTRACED"}, {unix.WEXITED, "WEXITED"},
	{unix.WCONTINUED, "WCONTINUED"}, {unix.WNOWAIT, "WNOWAIT"}, {0x20000000, "__WNOTHREAD"},
	{0x40000000, "__WALL"}, {0x80000000, "__WCLONE"},
}

var msgFlags = []flag{
	{unix.MSG_OOB, "MSG_OOB"}, {unix.MSG_PEEK, "MSG_PEEK"}, {unix.MSG_DONTROUTE, "MSG_DONTROUTE"},
	{unix.MSG_CTRUNC, "MSG_CTRUNC"}, {unix.MSG_TRUNC, "MSG_TRUNC"}, {unix.MSG_DONTWAIT, "MSG_DONTWAIT"},
	{unix.MSG_EOR, "MSG_EOR"}, {unix.MSG_WAITALL, "MSG_WAITALL"}, {unix.MSG_NOSIGNAL, "MSG_NOSIGNAL"},
	{unix.MSG_MORE, "MSG_MORE"}, {unix.MSG_WAITFORONE, "MSG_WAITFORONE"},
	{unix.MSG_FASTOPEN, "MSG_FASTOPEN"}, {unix.MSG_CMSG_CLOEXEC, "MSG_CMSG_CLOEXEC"},
	{unix.MSG_ERRQUEUE, "MSG_ERRQUEUE"},
}

var prctlOps = []flag{
	{unix.PR_SET_PDEATHSIG, "PR_SET_PDEATHSIG"}, {unix.PR_GET_PDEATHSIG, "PR_GET_PDEATHSIG"},
	{unix.PR_GET_DUMPABLE, "PR_GET_DUMPABLE"}, {unix.PR_SET_DUMPABLE, "PR_SET_DUMPABLE"},
	{unix.PR_SET_NAME, "PR_SET_NAME"}, {unix.PR_GET_NAME, "PR_GET_NAME"},
	{unix.PR_SET_SECCOMP, "PR_SET_SECCOMP"}, {unix.PR_CAPBSET_READ, "PR_CAPBSET_READ"},
	{unix.PR_SET_MM, "PR_SET_MM"}, {unix.PR_SET_CHILD_SUBREAPER, "PR_SET_CHILD_SUBREAPER"},
	{unix.PR_SET_NO_NEW_PRIVS, "PR_SET_NO_NEW_PRIVS"}, {unix.PR_SET_THP_DISABLE, "PR_SET_THP_DISABLE"},
	{unix.PR_SET_VMA, "PR_SET_VMA"}, {unix.PR_SET_PTRACER, "PR_SET_PTRACER"},
}

var archPrctlOps = []flag{
	{0x1001, "ARCH_SET_GS"}, {0x1002, "ARCH_SET_FS"}, {0x1003, "ARCH_GET_FS"},
	{0x1004, "ARCH_GET_GS"}, {0x1011, "ARCH_GET_CPUID"}, {0x1012, "ARCH_SET_CPUID"},
}
