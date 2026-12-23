package sys

import (
	"strings"
	"testing"

	"golang.org/x/sys/unix"
)

func call(name string, args [6]uint64, caps [2]Payload, ret int64) string {
	s := Lookup(Number(name))
	return s.Name + "(" + strings.Join(FormatArgs(s, args, caps), ", ") + ") = " + FormatRet(s, ret)
}

func TestFormat(t *testing.T) {
	cases := []struct{ got, want string }{
		{call("openat", [6]uint64{uint64(0xffffffffffffff9c), 0x1000, unix.O_RDONLY | unix.O_CLOEXEC},
			[2]Payload{{Data: []byte("/etc/x.conf")}}, -2),
			`openat(AT_FDCWD, "/etc/x.conf", O_RDONLY|O_CLOEXEC, 00) = -1 ENOENT (no such file or directory)`},
		{call("read", [6]uint64{0xffffffff, 0x7ffd, 255}, [2]Payload{}, -9),
			`read(-1, 0x7ffd, 255) = -1 EBADF (bad file descriptor)`},
		{call("write", [6]uint64{2, 0x10, 6}, [2]Payload{{Data: []byte("oops\n\x01")}}, 6),
			`write(2, "oops\n\x01", 6) = 6`},
		{call("mmap", [6]uint64{0, 4096, 3, 0x22, 0xffffffff, 0}, [2]Payload{}, 0x7f0000000000),
			`mmap(NULL, 4096, PROT_READ|PROT_WRITE, MAP_PRIVATE|MAP_ANONYMOUS, -1, 0x0) = 0x7f0000000000`},
		{call("connect", [6]uint64{3, 0x10, 16}, [2]Payload{{Data: []byte{2, 0, 0x1f, 0x90, 127, 0, 0, 1}}}, -111),
			`connect(3, {AF_INET, 127.0.0.1:8080}, 16) = -1 ECONNREFUSED (connection refused)`},
		{call("clone", [6]uint64{unix.CLONE_VM | unix.CLONE_THREAD | 17}, [2]Payload{}, 1234),
			`clone(CLONE_VM|CLONE_THREAD|SIGCHLD, NULL, NULL, NULL, 0x0) = 1234`},
		{call("wait4", [6]uint64{0xffffffff, 0x10}, [2]Payload{{Data: []byte{0x8b, 0, 0, 0}}}, 42),
			`wait4(-1, [WIFSIGNALED(s) && WTERMSIG(s) == SIGSEGV && WCOREDUMP(s)], 0, NULL) = 42`},
		{call("execve", [6]uint64{1, 2, 3}, [2]Payload{{Data: []byte("/bin/ls")}, {Data: []byte("ls\x00-l\x00")}}, 0),
			`execve("/bin/ls", ["ls", "-l"], 0x3) = 0`},
	}
	for _, c := range cases {
		if c.got != c.want {
			t.Errorf("\n got %s\nwant %s", c.got, c.want)
		}
	}
}

func TestCaptureRules(t *testing.T) {
	if c := Lookup(Number("read")).Caps[0]; c.Kind != CapBuf || !c.Exit || c.Len != LenRet {
		t.Errorf("read capture: %+v", c)
	}
	if c := Lookup(Number("renameat2")).Caps; c[0].Arg != 1 || c[1].Arg != 3 {
		t.Errorf("renameat2 should capture both paths: %+v", c)
	}
	if c := Lookup(Number("accept4")).Caps[0]; c.Kind != CapSock || !c.Exit || !c.LenPtr || c.Len != 2 {
		t.Errorf("accept4 capture: %+v", c)
	}
}

func TestFold(t *testing.T) {
	read, write, open := Number("read"), Number("write"), Number("openat")
	if !CanFold(read, 3, 3, 10, 20) {
		t.Error("two successful reads of fd 3 should fold")
	}
	if CanFold(read, 3, 4, 10, 10) {
		t.Error("different fds must not fold")
	}
	if CanFold(read, 3, 3, -9, 10) || !CanFold(read, 3, 3, -11, -11) || CanFold(read, 3, 3, -11, -4) {
		t.Error("outcome classes must match")
	}
	if CanFold(write, 2, 2, 5, 5) {
		t.Error("stderr writes are messages and must not fold")
	}
	if CanFold(open, uint64(0xffffffffffffff9c), uint64(0xffffffffffffff9c), 3, 4) {
		t.Error("opens capture paths and must not fold")
	}
}

func TestSignals(t *testing.T) {
	if SignalName(11) != "SIGSEGV" || SignalName(36) != "SIGRTMIN+2" || SignalNumber("SIGABRT") != 6 {
		t.Error("signal names")
	}
	if CodeName(11, 1) != "SEGV_MAPERR" || CodeName(11, 0x80) != "SI_KERNEL" || CodeName(6, -6) != "SI_TKILL" {
		t.Error("si_code names")
	}
	if Default(11) != DispCore || Default(17) != DispIgnore || Default(15) != DispTerm {
		t.Error("default dispositions")
	}
}
