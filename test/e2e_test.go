// Package e2e runs the faultline binary against small C/C++ programs that
// fail in known ways and checks what the report says about them.
package e2e

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/zxan/faultline/internal/report"
)

var (
	bin  string // the faultline binary under test
	work string // compiled test programs
)

func TestMain(m *testing.M) {
	for _, tool := range []string{"gcc", "g++"} {
		if _, err := exec.LookPath(tool); err != nil {
			fmt.Println("skipping e2e tests:", tool, "not found")
			os.Exit(0)
		}
	}
	var err error
	work, err = os.MkdirTemp("", "faultline-e2e-")
	if err != nil {
		panic(err)
	}
	bin = filepath.Join(work, "faultline")
	if out, err := exec.Command("go", "build", "-o", bin, "../cmd/faultline").CombinedOutput(); err != nil {
		fmt.Printf("build failed: %v\n%s", err, out)
		os.Exit(1)
	}
	code := m.Run()
	os.RemoveAll(work)
	os.Exit(code)
}

// compile builds testdata/progs/<src> once per flag set.
func compile(t *testing.T, src string, flags ...string) string {
	t.Helper()
	cc := "gcc"
	if strings.HasSuffix(src, ".cpp") {
		cc = "g++"
	}
	out := filepath.Join(work, strings.TrimSuffix(src, filepath.Ext(src))+strings.Join(flags, ""))
	if _, err := os.Stat(out); err == nil {
		return out
	}
	args := append([]string{"-g", "-pthread", "-o", out, filepath.Join("..", "testdata", "progs", src)}, flags...)
	if b, err := exec.Command(cc, args...).CombinedOutput(); err != nil {
		t.Fatalf("%s %v: %v\n%s", cc, args, err, b)
	}
	return out
}

// run executes 'faultline run' on a program and returns its reports and
// exit code.
func run(t *testing.T, prog string, extra ...string) ([]*report.Report, int) {
	t.Helper()
	return run2(t, "run", append(extra, prog)...)
}

// run2 executes a faultline subcommand; the last argument is its target.
func run2(t *testing.T, sub string, rest ...string) ([]*report.Report, int) {
	t.Helper()
	args := []string{sub, "--format", "json", "--save", filepath.Join(work, "reports")}
	// FAULTLINE_BACKEND=ebpf runs the whole suite against the eBPF recorder
	// (needs root; see scripts/vmtest.sh).
	if b := os.Getenv("FAULTLINE_BACKEND"); b != "" {
		args = append(args, "--backend", b)
	}
	args = append(args, rest...)
	cmd := exec.Command(bin, args...)
	var stdout, stderr bytes.Buffer
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	err := cmd.Run()
	code := 0
	if ee, ok := err.(*exec.ExitError); ok {
		code = ee.ExitCode()
	} else if err != nil {
		t.Fatal(err)
	}
	// The program's own stdout is interleaved before the JSON report(s).
	var reps []*report.Report
	data := stdout.Bytes()
	for {
		i := bytes.Index(data, []byte("{\n  \"schema\""))
		if i < 0 {
			break
		}
		dec := json.NewDecoder(bytes.NewReader(data[i:]))
		var r report.Report
		if err := dec.Decode(&r); err != nil {
			t.Fatalf("bad report JSON: %v\n%s", err, data[i:])
		}
		reps = append(reps, &r)
		data = data[i+int(dec.InputOffset()):]
	}
	if testing.Verbose() {
		t.Logf("stderr:\n%s", stderr.String())
	}
	return reps, code
}

func ids(r *report.Report) []string {
	var out []string
	for _, f := range r.Findings {
		out = append(out, f.ID)
	}
	return out
}

func find(r *report.Report, id string) *report.Finding {
	for i := range r.Findings {
		if r.Findings[i].ID == id {
			return &r.Findings[i]
		}
	}
	return nil
}

func frame(th *report.Thread, fn string) *report.Frame {
	for i := range th.Frames {
		if th.Frames[i].Func == fn {
			return &th.Frames[i]
		}
	}
	return nil
}

func trigger(r *report.Report) *report.Thread {
	for i := range r.Threads {
		if r.Threads[i].Trigger {
			return &r.Threads[i]
		}
	}
	return nil
}

type scenario struct {
	src    string
	flags  []string
	code   int      // expected exit status of faultline (the program's)
	fault  string   // expected first finding
	causes []string // findings that must be present
	match  []string // regexps that must match the fault's or a cause's text
	check  func(t *testing.T, r *report.Report)
}

var scenarios = []scenario{
	{src: "cfgnull.c", code: 139, fault: "segv.null", causes: []string{"cause.failed-call"},
		match: []string{`fgets`, `cfgnull\.c:10`, `faultline-test\.conf`}},
	{src: "ebadf.c", code: 139, fault: "segv.null", causes: []string{"cause.unchecked-fd"},
		match: []string{`openat failed with ENOENT, and its -1 was used`, `0x5, 5 bytes past NULL`}},
	{src: "closerace.c", code: 139, fault: "segv.null", causes: []string{"cause.use-after-close"},
		match: []string{`fd \d+ was closed by another thread`},
		check: func(t *testing.T, r *report.Report) {
			f := find(r, "cause.use-after-close")
			a, b := r.Events[f.Events[0]], r.Events[f.Events[1]]
			if a.Name != "close" || b.Name != "read" || a.TID == b.TID {
				t.Errorf("use-after-close should cite a close and a read on different threads: %+v %+v", a, b)
			}
		}},
	{src: "assertfail.c", code: 134, fault: "abort.assert",
		match: []string{"Assertion failed: b != 0", `checked_div at .*assertfail\.c:6`}},
	{src: "doublefree.c", code: 134, fault: "abort.heap", match: []string{`double free detected`, `conn_close`}},
	{src: "recurse.c", code: 139, fault: "segv.stack", match: []string{`walk appears \d+ times`}},
	// 0xdeadbeef0008 is non-canonical with 4-level paging (a #GP, which the
	// kernel reports without an address) but canonical with 5-level paging
	// (an ordinary fault at that address): both are right, per machine.
	{src: "wildptr.c", code: 139, fault: "segv.gp|segv.wild", match: []string{`0xdeadbeef`}},
	{src: "rodata.c", code: 139, fault: "segv.readonly", match: []string{`\.rodata`, `shout`}},
	{src: "nullfn.c", code: 139, fault: "segv.jump", match: []string{`NULL function pointer`, `dispatch \(nullfn\.c:6\)`},
		check: func(t *testing.T, r *report.Report) {
			if th := trigger(r); len(th.Frames) < 2 || th.Frames[1].How != "badpc" || th.Frames[1].Func != "dispatch" {
				t.Errorf("caller of the NULL call should be recovered from [rsp]: %+v", th.Frames)
			}
		}},
	{src: "divzero.c", code: 136, fault: "fpe.div", match: []string{`divisor in memory is 0`, `average`}},
	{src: "exitfail.c", code: 3, fault: "exit", causes: []string{"cause.failed-call"},
		match: []string{`exit was called from die`, `ECONNREFUSED`, `connect: Connection refused`}},
	{src: "sigpipe.c", code: 141, fault: "sigpipe", match: []string{`write on fd \d+ \(pipe:`}},
	{src: "forkcrash.c", code: 0, fault: "segv.null", causes: []string{"cause.exec"},
		match: []string{`Failed to execute "/nonexistent/helper"`}},
	{src: "throw.cpp", code: 134, fault: "abort.exception",
		match: []string{`std::invalid_argument`, `port must not be empty`, `parse_port \(throw\.cpp:6\)`}},
	{src: "stacksmash.c", flags: []string{"-fstack-protector-strong", "-O0"}, code: 134, fault: "abort.stackprotector",
		match: []string{`copy_name`}},
	{src: "blocked.c", code: 139, fault: "segv.null", causes: []string{"context.blocked"},
		check: func(t *testing.T, r *report.Report) {
			blocked := map[string]bool{}
			for _, th := range r.Threads {
				if th.InFlight >= 0 {
					blocked[r.Events[th.InFlight].Name] = true
				}
				if !th.Trigger && frame(&th, "waiter") == nil && frame(&th, "sleeper") == nil {
					t.Errorf("thread %d stack should reach its start routine: %+v", th.TID, th.Frames)
				}
			}
			if !blocked["read"] || !blocked["clock_nanosleep"] {
				t.Errorf("want threads blocked in read and clock_nanosleep, got %v", blocked)
			}
		}},
}

func TestScenarios(t *testing.T) {
	for _, sc := range scenarios {
		sc := sc
		t.Run(strings.TrimSuffix(sc.src, filepath.Ext(sc.src)), func(t *testing.T) {
			t.Parallel()
			reps, code := run(t, compile(t, sc.src, sc.flags...))
			if code != sc.code {
				t.Errorf("exit status %d, want %d", code, sc.code)
			}
			if len(reps) != 1 {
				t.Fatalf("got %d reports, want 1", len(reps))
			}
			r := reps[0]
			got := ids(r)
			if len(got) == 0 || !regexp.MustCompile("^("+sc.fault+")$").MatchString(got[0]) {
				t.Fatalf("first finding %v, want %s", got, sc.fault)
			}
			for _, c := range sc.causes {
				if find(r, c) == nil {
					t.Errorf("missing finding %s in %v", c, got)
				}
			}
			var text strings.Builder
			for _, f := range r.Findings {
				text.WriteString(f.Title + "\n" + f.Detail + "\n")
			}
			for _, m := range sc.match {
				if !regexp.MustCompile(m).MatchString(text.String()) {
					t.Errorf("findings do not match %q:\n%s", m, text.String())
				}
			}
			for _, f := range r.Findings {
				for _, i := range f.Events {
					if i < 0 || i >= len(r.Events) {
						t.Errorf("finding %s cites event %d of %d", f.ID, i, len(r.Events))
					}
				}
			}
			if sc.check != nil {
				sc.check(t, r)
			}
		})
	}
}

func TestCleanRunHasNoReport(t *testing.T) {
	reps, code := run(t, compile(t, "clean.c"))
	if code != 0 || len(reps) != 0 {
		t.Fatalf("clean run: exit %d, %d reports", code, len(reps))
	}
	reps, code = run(t, compile(t, "clean.c"), "--report", "always")
	if code != 0 || len(reps) != 1 || reps[0].Trigger.Kind != "exit" || *reps[0].Trigger.ExitCode != 0 {
		t.Fatalf("--report always should produce one exit report, got %d (exit %d)", len(reps), code)
	}
}

// TestUnwindMatchesGDB compares faultline's stack for optimized code (no frame
// pointers, inlined calls) with gdb's.
func TestUnwindMatchesGDB(t *testing.T) {
	if _, err := exec.LookPath("gdb"); err != nil {
		t.Skip("gdb not installed")
	}
	for _, sc := range []struct {
		src   string
		flags []string
	}{
		{"inlined.c", []string{"-O2", "-fomit-frame-pointer"}},
		{"throw.cpp", []string{"-O2"}},
		{"cfgnull.c", []string{"-O1"}},
	} {
		prog := compile(t, sc.src, sc.flags...)
		reps, _ := run(t, prog)
		if len(reps) != 1 {
			t.Fatalf("%s: no report", sc.src)
		}
		var ours []string
		for _, f := range trigger(reps[0]).Frames {
			ours = append(ours, f.Func)
		}
		out, _ := exec.Command("gdb", "-q", "-batch", "-nx", "-ex", "set debuginfod enabled off",
			"-ex", "run", "-ex", "bt", prog).CombinedOutput()
		re := regexp.MustCompile(`(?m)^#\d+\s+(?:0x[0-9a-f]+ in )?([\w:~<>]+)`)
		var theirs []string
		for _, m := range re.FindAllStringSubmatch(string(out), -1) {
			theirs = append(theirs, m[1])
		}
		if len(theirs) == 0 {
			t.Fatalf("%s: could not parse gdb backtrace:\n%s", sc.src, out)
		}
		// gdb and faultline may name libc internals differently; compare the
		// sequence of frames that gdb names in the program itself.
		j := 0
		for _, fn := range theirs {
			if !isProgramFunc(fn) {
				continue
			}
			for j < len(ours) && ours[j] != fn {
				j++
			}
			if j == len(ours) {
				t.Errorf("%s: gdb frame %q missing or out of order in ours\nours:  %v\ngdb:   %v", sc.src, fn, ours, theirs)
				break
			}
		}
	}
}

func isProgramFunc(fn string) bool {
	switch fn {
	case "main", "descend", "sum_two", "key_of", "parse_port", "load_setting":
		return true
	}
	return false
}

// TestWatch runs the system-wide recorder and crashes programs that know
// nothing about faultline. eBPF backend only (needs root).
func TestWatch(t *testing.T) {
	if os.Getenv("FAULTLINE_BACKEND") != "ebpf" {
		t.Skip("watch mode needs the eBPF backend (FAULTLINE_BACKEND=ebpf, as root)")
	}
	progs := map[string]string{"cfgnull": "segv.null", "closerace": "segv.null", "nullfn": "segv.jump", "doublefree": "abort.heap"}
	dir := filepath.Join(work, "watch")
	cmd := exec.Command(bin, "watch", "--dir", dir)
	stderr, _ := cmd.StderrPipe()
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() { cmd.Process.Signal(os.Interrupt); cmd.Wait() }()
	buf := make([]byte, 256)
	if n, _ := stderr.Read(buf); !strings.Contains(string(buf[:n]), "recording") {
		t.Fatalf("watch did not start: %s", buf[:n])
	}
	for name := range progs {
		exec.Command(compile(t, name+".c")).Run() // crashes, unobserved by anything but the kernel
	}
	var reps []*report.Report
	for deadline := time.Now().Add(10 * time.Second); time.Now().Before(deadline) && len(reps) < len(progs); time.Sleep(100 * time.Millisecond) {
		reps = reps[:0]
		files, _ := filepath.Glob(filepath.Join(dir, "*.json"))
		for _, f := range files {
			fh, err := os.Open(f)
			if err != nil {
				continue
			}
			if r, err := report.Read(fh); err == nil {
				reps = append(reps, r)
			}
			fh.Close()
		}
	}
	got := map[string]*report.Report{}
	for _, r := range reps {
		got[filepath.Base(r.Process.Exe)] = r
	}
	for name, fault := range progs {
		r := got[name]
		if r == nil {
			t.Errorf("%s: no report (have %v)", name, len(reps))
			continue
		}
		if ids := ids(r); len(ids) == 0 || ids[0] != fault {
			t.Errorf("%s: first finding %v, want %s", name, ids, fault)
		}
		th := trigger(r)
		if th == nil || frame(th, "main") == nil {
			t.Errorf("%s: crashing stack should reach main: %+v", name, th)
		} else if f := frame(th, "main"); f.File == "" {
			t.Errorf("%s: main should have a source location", name)
		}
	}
	if r := got["closerace"]; r != nil && find(r, "cause.use-after-close") == nil {
		t.Errorf("closerace: history should show the cross-thread close: %v", ids(r))
	}
}

// canAttach skips a test when Yama forbids attaching to a non-child.
func canAttach(t *testing.T) {
	t.Helper()
	b, _ := os.ReadFile("/proc/sys/kernel/yama/ptrace_scope")
	if s := strings.TrimSpace(string(b)); s != "" && s != "0" && os.Geteuid() != 0 {
		t.Skipf("kernel.yama.ptrace_scope=%s forbids attaching to a non-child without root", s)
	}
}

// startReady starts a program and waits for it to print "ready".
func startReady(t *testing.T, prog string, args ...string) *exec.Cmd {
	t.Helper()
	cmd := exec.Command(prog, args...)
	out, _ := cmd.StdoutPipe()
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 16)
	if n, _ := out.Read(buf); !strings.Contains(string(buf[:n]), "ready") {
		t.Fatalf("target did not start: %q", buf[:n])
	}
	return cmd
}

func TestAttachCatchesCrash(t *testing.T) {
	canAttach(t)
	target := startReady(t, compile(t, "latecrash.c"))
	defer target.Wait()
	reps, code := run2(t, "attach", fmt.Sprint(target.Process.Pid))
	if code != 0 || len(reps) != 1 {
		t.Fatalf("attach: exit %d, %d reports", code, len(reps))
	}
	r := reps[0]
	if ids := ids(r); len(ids) == 0 || ids[0] != "segv.null" {
		t.Fatalf("first finding %v, want segv.null", ids)
	}
	if th := trigger(r); frame(th, "main") == nil {
		t.Errorf("stack should reach main: %+v", th.Frames)
	}
	if os.Getenv("FAULTLINE_BACKEND") == "ebpf" {
		found := false
		for _, e := range r.Events {
			found = found || strings.Contains(e.Text, "/nonexistent/state.db")
		}
		if !found {
			t.Error("eBPF attach should record history from the moment of attaching")
		}
	}
}

func TestAttachDetaches(t *testing.T) {
	canAttach(t)
	target := startReady(t, compile(t, "latecrash.c"), "exit")
	cmd := exec.Command(bin, "attach", "--save", filepath.Join(work, "reports"), fmt.Sprint(target.Process.Pid))
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	time.Sleep(300 * time.Millisecond)
	cmd.Process.Signal(os.Interrupt)
	if err := cmd.Wait(); err != nil {
		t.Fatalf("faultline attach did not exit cleanly after ^C: %v\n%s", err, stderr.String())
	}
	// The target must carry on unharmed and exit with its own status.
	err := target.Wait()
	if ee, ok := err.(*exec.ExitError); !ok || ee.ExitCode() != 7 {
		t.Fatalf("target after detach: %v (want exit status 7)", err)
	}
}

func TestGoPanic(t *testing.T) {
	out := filepath.Join(work, "gopanic")
	cmd := exec.Command("go", "build", "-o", out, "main.go")
	cmd.Dir = filepath.Join("..", "testdata", "progs", "gopanic")
	cmd.Env = append(os.Environ(), "GO111MODULE=off")
	if b, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("go build: %v\n%s", err, b)
	}
	reps, code := run(t, out)
	if code != 2 || len(reps) != 1 {
		t.Fatalf("exit %d, %d reports", code, len(reps))
	}
	f := reps[0].Findings[0]
	if f.ID != "go.panic" || !strings.Contains(f.Title, "nil pointer dereference") || !strings.Contains(f.Detail, "main.main at ") {
		t.Errorf("want a Go panic finding naming main.main, got %+v", f)
	}
	if find(reps[0], "cause.failed-call") == nil {
		t.Errorf("the failed open of the config should be a cause: %v", ids(reps[0]))
	}
}

func TestProcessTrees(t *testing.T) {
	// One report for the program the user ran; none for its children's
	// ordinary non-zero exits; threads spawning children must not hang.
	done := make(chan struct{})
	go func() {
		defer close(done)
		reps, code := run(t, compile(t, "spawnmany.c"), "--report", "always")
		if code != 0 || len(reps) != 1 || !strings.HasSuffix(reps[0].Process.Exe, "spawnmany") {
			t.Errorf("spawnmany --report always: exit %d, %d reports", code, len(reps))
		}
	}()
	select {
	case <-done:
	case <-time.After(30 * time.Second):
		t.Fatal("tracer hung on threads spawning children")
	}
	reps, _ := run2(t, "run", "/bin/sh", "-c", "ls /nonexistent 2>/dev/null; true")
	if len(reps) != 0 {
		t.Errorf("a child's failing exit inside a script should not be reported: %d reports", len(reps))
	}
}

func TestSentSignalIsNotAFault(t *testing.T) {
	reps, code := run(t, compile(t, "selfkill.c"))
	if code != 139 || len(reps) != 1 {
		t.Fatalf("exit %d, %d reports", code, len(reps))
	}
	if f := reps[0].Findings[0]; f.ID != "signal.term" || !strings.Contains(f.Detail, "sent by the process itself") {
		t.Errorf("a SIGSEGV sent with kill should be reported as sent, got %+v", f)
	}
}

func checkDeadlock(t *testing.T, r *report.Report) {
	t.Helper()
	f := find(r, "hang.deadlock")
	if f == nil {
		t.Fatalf("no deadlock finding: %v", ids(r))
	}
	for _, want := range []string{"transfer (deadlock.c:", "audit (deadlock.c:"} {
		if !strings.Contains(f.Detail, want) {
			t.Errorf("deadlock should name %q: %s", want, f.Detail)
		}
	}
}

func TestTimeoutFindsDeadlock(t *testing.T) {
	reps, code := run(t, compile(t, "deadlock.c"), "--timeout", "1s")
	if code != 124 || len(reps) != 1 || reps[0].Trigger.Kind != "hang" {
		t.Fatalf("want one hang report and exit 124, got exit %d, %d reports", code, len(reps))
	}
	checkDeadlock(t, reps[0])
}

func TestSnapshotFindsDeadlock(t *testing.T) {
	canAttach(t)
	target := startReady(t, compile(t, "deadlock.c"))
	defer func() { target.Process.Kill(); target.Wait() }()
	time.Sleep(300 * time.Millisecond) // let both threads take their first lock
	reps, code := run2(t, "snapshot", fmt.Sprint(target.Process.Pid))
	if code != 0 || len(reps) != 1 {
		t.Fatalf("snapshot: exit %d, %d reports", code, len(reps))
	}
	checkDeadlock(t, reps[0])
	// The snapshot must leave the process as it was: alive, and detached.
	if err := target.Process.Signal(syscall.Signal(0)); err != nil {
		t.Errorf("target gone after the snapshot: %v", err)
	}
	if st, _ := os.ReadFile(fmt.Sprintf("/proc/%d/status", target.Process.Pid)); strings.Contains(string(st), "TracerPid:\t") && !strings.Contains(string(st), "TracerPid:\t0") {
		t.Errorf("target still traced after the snapshot")
	}
}
