package ptrace

import (
	"errors"
	"fmt"
	"os"
	"os/signal"
	"runtime"
	"sort"
	"strings"
	"sync/atomic"
	"syscall"
	"time"

	"golang.org/x/sys/unix"

	"github.com/zxan/faultline/internal/event"
	"github.com/zxan/faultline/internal/proc"
	"github.com/zxan/faultline/internal/sys"
)

// Policy says which process endings get a snapshot.
type Policy uint8

const (
	OnCrash   Policy = iota // death by a fatal signal
	OnFailure               // ...or a nonzero exit status
	Always                  // ...or any exit
)

// Reason is what triggered a snapshot.
type Reason uint8

const (
	Crash  Reason = iota // fatal signal about to be delivered
	Exit                 // process is exiting (exit status in ExitCode)
	Killed               // process died without warning (SIGKILL); history only
	Hang                 // requested while the process runs (snapshot, timeout)
)

// Config controls a trace.
type Config struct {
	Geometry event.Geometry
	// Record enables the seccomp-based syscall recorder. Leave it off when
	// another recorder (eBPF) is collecting history; crash catching still works.
	Record bool
	// Trace selects syscalls to record, indexed by number. nil means DefaultTrace().
	Trace  []bool
	Policy Policy
	// Frozen is called with each snapshot while the process is still stopped,
	// so it may read process memory (unwinding). It must not resume threads.
	Frozen func(*Snapshot)
	// Started is called once the root process is under control, before it
	// runs its first instruction of the target program.
	Started func(pid int) error
	// KeepDeadThreads bounds how many exited threads' rings are kept per process.
	KeepDeadThreads int
	// Snap, when it receives, freezes the root process and takes a Hang
	// snapshot; the process then continues. Closing Detach ends the trace.
	Snap   <-chan struct{}
	Detach <-chan struct{}
	// AfterSnap says what happens after a requested snapshot; SnapNote
	// says why it was requested.
	AfterSnap AfterSnap
	SnapNote  string
}

// AfterSnap is what a requested snapshot is followed by.
type AfterSnap uint8

const (
	Continue AfterSnap = iota // let the process run on
	LetGo                     // detach (faultline snapshot)
	Kill                      // kill every traced process (run --timeout)
)

// Snapshot is the state of one process at a trigger.
type Snapshot struct {
	Reason   Reason
	Pid, TID int // process, and the thread that triggered
	Signal   *Siginfo
	ExitCode int // for Exit: wait status of the exit
	Mono     uint64
	Wall     time.Time
	Exe, Cwd string
	Argv     []string
	Status   proc.Status
	Maps     proc.Maps
	FDs      []proc.FD
	Threads  []Thread
	// Events is the merged history of the process. Filled when Record is on;
	// otherwise the Frozen callback supplies it.
	Events []event.Event
	Mem    proc.Reader // valid only inside Frozen
	Note   string      // why a Hang snapshot was taken ("timeout", "snapshot")
}

// Thread is one thread's state in a snapshot.
type Thread struct {
	TID     int
	Comm    string
	State   string
	Regs    unix.PtraceRegs
	RegsOK  bool
	Trigger bool
}

// Result describes a finished trace.
type Result struct {
	Status    unix.WaitStatus // of the root process
	Snapshots []*Snapshot
}

type thread struct {
	tid, tgid int
	ring      *event.Ring
	inSys     bool // seccomp entry seen, waiting for the exit stop
	fresh     bool // auto-attached, initial stop not yet seen
	exiting   bool // past PTRACE_EVENT_EXIT: no user state left to capture
	nr        int  // the in-flight syscall, while inSys
	args      [6]uint64
}

type process struct {
	dead    []*event.Ring // rings of exited threads, newest last
	snapped bool          // a snapshot was taken for this process
	argv    []string
}

type tracer struct {
	cfg     Config
	poll    bool        // attach mode: poll wait4, so snapshot and detach requests are noticed
	kicked  atomic.Bool // run mode: a snapshot was requested by stopping the process
	threads map[int]*thread
	procs   map[int]*process
	root    int
	res     Result
	pending []stop // stops collected while freezing, handled afterwards
	base    time.Time
	baseNs  uint64
}

type stop struct {
	tid int
	ws  unix.WaitStatus
}

// DefaultTrace selects every syscall except hot ones that are almost never
// evidence: futex, clock and identity queries, signal-mask churn. Recording
// them through ptrace would cost ~two context switches each for nothing.
func DefaultTrace() []bool {
	t := make([]bool, sys.Max)
	for i := range t {
		t[i] = true
	}
	for _, name := range []string{"futex", "sched_yield", "clock_gettime", "clock_getres",
		"gettimeofday", "time", "getpid", "gettid", "getppid", "getuid", "geteuid", "getgid",
		"getegid", "rt_sigprocmask", "rseq", "getcpu", "membarrier", "madvise", "getrandom",
		"sched_getaffinity", "restart_syscall"} {
		if nr := sys.Number(name); nr >= 0 {
			t[nr] = false
		}
	}
	return t
}

// Run starts argv[0] under the tracer and follows it, and every process and
// thread it creates, until all have exited.
func Run(cfg Config, argv []string, attr *os.ProcAttr) (*Result, error) {
	if cfg.Record {
		if err := cfg.Geometry.Validate(); err != nil {
			return nil, err
		}
	}
	if cfg.Trace == nil {
		cfg.Trace = DefaultTrace()
	}
	if cfg.KeepDeadThreads == 0 {
		cfg.KeepDeadThreads = 16
	}
	// Every ptrace request must come from the thread that became the tracer.
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()

	// The child shares our terminal: let it, not us, decide about ^C and ^\.
	signal.Ignore(syscall.SIGINT, syscall.SIGQUIT)
	defer signal.Reset(syscall.SIGINT, syscall.SIGQUIT)

	t := &tracer{cfg: cfg, threads: map[int]*thread{}, procs: map[int]*process{}, base: time.Now()}
	t.baseNs = monoNow()

	sysattr := *attr
	sp := &syscall.SysProcAttr{}
	if attr.Sys != nil {
		*sp = *attr.Sys
	}
	sp.Ptrace = true
	sysattr.Sys = sp
	p, err := os.StartProcess(argv[0], argv, &sysattr)
	if err != nil {
		return nil, err
	}
	pid := p.Pid
	t.root = pid
	if err := t.takeOver(pid); err != nil {
		unix.Kill(pid, unix.SIGKILL)
		wait4(pid)
		return nil, err
	}
	if cfg.Started != nil {
		if err := cfg.Started(pid); err != nil {
			unix.Kill(pid, unix.SIGKILL)
			t.drain()
			return nil, err
		}
	}
	t.procs[pid] = &process{argv: argv}
	t.addThread(pid, pid)
	if err := t.resume(t.threads[pid], 0); err != nil {
		return nil, err
	}
	if cfg.Snap != nil {
		// Recording needs a blocking wait4 (polling would add latency to
		// every syscall), so a snapshot request wakes the tracer the way
		// everything else does: with a stop. The SIGSTOP is recognised and
		// swallowed in onSignal.
		go func() {
			if _, ok := <-cfg.Snap; ok {
				t.kicked.Store(true)
				unix.Kill(pid, unix.SIGSTOP)
			}
		}()
	}
	t.loop()
	return &t.res, nil
}

// takeOver converts the PTRACE_TRACEME child (stopped after exec) into a
// PTRACE_SEIZE'd tracee, which is what makes PTRACE_INTERRUPT and
// PTRACE_LISTEN available, and installs the syscall filter.
func (t *tracer) takeOver(pid int) error {
	if _, ws, err := wait4(pid); err != nil || !ws.Stopped() {
		return fmt.Errorf("ptrace: child did not stop after exec: %v %v", ws, err)
	}
	// Detach leaving SIGSTOP pending, then seize. The child cannot run a
	// single instruction in between: the pending SIGSTOP stops it first.
	if err := detach(pid, int(unix.SIGSTOP)); err != nil {
		return err
	}
	opts := optSysGood | optFork | optVfork | optClone | optExec | optExit | optExitKill
	if t.cfg.Record {
		opts |= optSeccomp
	}
	if err := seize(pid, opts); err != nil {
		return fmt.Errorf("ptrace: seize %d: %w", pid, err)
	}
	if _, _, err := wait4(pid); err != nil { // the SIGSTOP
		return err
	}
	if !t.cfg.Record {
		return nil
	}
	// Run to the first syscall the new image makes and hijack it.
	if err := toSyscall(pid, 0); err != nil {
		return err
	}
	if _, ws, err := wait4(pid); err != nil || ws.StopSignal() != syscallTrap {
		return fmt.Errorf("ptrace: no first syscall: %v %v", ws, err)
	}
	return installFilter(pid, buildFilter(t.cfg.Trace))
}

func monoNow() uint64 {
	var ts unix.Timespec
	unix.ClockGettime(unix.CLOCK_MONOTONIC, &ts)
	return uint64(ts.Nano())
}

// now is CLOCK_MONOTONIC in ns, via Go's vDSO-backed monotonic clock rather
// than a clock_gettime syscall per event.
func (t *tracer) now() uint64 { return t.baseNs + uint64(time.Since(t.base)) }

func (t *tracer) addThread(tid, tgid int) *thread {
	th := &thread{tid: tid, tgid: tgid}
	if t.cfg.Record {
		th.ring = event.NewRing(t.cfg.Geometry, uint32(tid), uint32(tgid))
	}
	t.threads[tid] = th
	if t.procs[tgid] == nil {
		t.procs[tgid] = &process{}
	}
	return th
}

// memOf reads memory through a specific thread: once a process's leader has
// exited (pthread_exit, or first to go in an exit_group), reads through the
// tgid fail although the other threads' memory is intact.
func (t *tracer) memOf(tid int) proc.Mem { return proc.Mem{Pid: tid} }

var (
	errDetach = errors.New("ptrace: detach requested")
	errSnap   = errors.New("ptrace: snapshot requested")
)

func (t *tracer) next() (int, unix.WaitStatus, error) {
	if len(t.pending) > 0 {
		s := t.pending[0]
		t.pending = t.pending[1:]
		return s.tid, s.ws, nil
	}
	if !t.poll {
		return wait4(-1)
	}
	// Attach mode traces no syscalls, so stops are rare and polling costs
	// nothing measurable; it lets a detach request through, which a
	// blocking wait4 on the tracer thread would not.
	for delay := time.Millisecond; ; {
		var ws unix.WaitStatus
		p, err := unix.Wait4(-1, &ws, unix.WALL|unix.WNOHANG, nil)
		if p > 0 || (err != nil && err != unix.EINTR) {
			return p, ws, err
		}
		select {
		case <-t.cfg.Detach:
			return 0, 0, errDetach
		case <-t.cfg.Snap:
			return 0, 0, errSnap
		case <-time.After(delay):
		}
		if delay < 20*time.Millisecond {
			delay *= 2
		}
	}
}

func (t *tracer) loop() {
	for len(t.threads) > 0 {
		tid, ws, err := t.next()
		if err != nil {
			if errors.Is(err, errDetach) {
				t.letGo()
				return
			}
			if errors.Is(err, errSnap) {
				t.manual()
				continue
			}
			if errors.Is(err, unix.ECHILD) {
				return
			}
			continue
		}
		t.handle(tid, ws)
	}
}

// Attach traces a running process (every thread, and everything it starts
// from now on) until it exits or detach is closed. It never injects a
// seccomp filter: a filter cannot be removed, and without a tracer its
// SECCOMP_RET_TRACE would make the selected syscalls fail with ENOSYS, so
// detaching would break the process. Attach therefore catches crashes but
// records history only through another recorder (eBPF).
func Attach(cfg Config, pid int) (*Result, error) {
	if cfg.KeepDeadThreads == 0 {
		cfg.KeepDeadThreads = 16
	}
	cfg.Record = false
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	t := &tracer{cfg: cfg, threads: map[int]*thread{}, procs: map[int]*process{},
		base: time.Now(), poll: true, root: pid}
	t.baseNs = monoNow()
	t.procs[pid] = &process{argv: proc.Cmdline(pid)}
	opts := optSysGood | optFork | optVfork | optClone | optExec | optExit
	// Threads may be created while we seize: repeat until the set is stable.
	// Threads they create later are attached automatically (TRACECLONE).
	for changed := true; changed; {
		changed = false
		tids, err := proc.Tasks(pid)
		if err != nil {
			return nil, err
		}
		for _, tid := range tids {
			if t.threads[tid] != nil {
				continue
			}
			if err := seize(tid, opts); err != nil {
				if len(t.threads) == 0 {
					return nil, fmt.Errorf("ptrace: attaching to %d: %w", pid, err)
				}
				continue // exited meanwhile
			}
			t.addThread(tid, pid)
			changed = true
		}
	}
	if cfg.Started != nil {
		if err := cfg.Started(pid); err != nil {
			t.letGo()
			return nil, err
		}
	}
	t.loop()
	return &t.res, nil
}

// manual freezes the root process on request and takes a Hang snapshot.
func (t *tracer) manual() {
	th := t.threads[t.root]
	if th == nil {
		for _, o := range t.threads { // the leader is gone: any thread will do
			if o.tgid == t.root && !o.exiting {
				th = o
				break
			}
		}
	}
	if th == nil || t.isPending(th.tid) || interrupt(th.tid) != nil {
		return
	}
	// Bounded, like the freeze itself: a thread in an uninterruptible wait
	// is snapshotted without registers rather than hanging the tracer.
	for deadline := time.Now().Add(250 * time.Millisecond); time.Now().Before(deadline); time.Sleep(200 * time.Microsecond) {
		var ws unix.WaitStatus
		p, err := unix.Wait4(th.tid, &ws, unix.WALL|unix.WNOHANG, nil)
		if p == 0 && err == nil {
			continue
		}
		if err != nil || !ws.Stopped() {
			if err == nil {
				t.pending = append(t.pending, stop{th.tid, ws})
			}
			return
		}
		if ptraceEvent(ws) != eventStop {
			t.pending = append(t.pending, stop{th.tid, ws})
		}
		break
	}
	t.manualFrom(th)
}

// manualFrom takes a Hang snapshot with th, which is stopped, as the trigger.
func (t *tracer) manualFrom(th *thread) {
	p := t.procs[th.tgid]
	if p == nil {
		return
	}
	snapped := p.snapped
	t.snapshot(th, Hang, nil, 0, t.now())
	if n := len(t.res.Snapshots); n > 0 {
		t.res.Snapshots[n-1].Note = t.cfg.SnapNote
	}
	p.snapped = snapped // a hang snapshot does not preclude a crash report
	if !t.isPending(th.tid) {
		t.resume(th, 0)
	}
	switch t.cfg.AfterSnap {
	case LetGo:
		t.letGo()
	case Kill:
		for tgid := range t.procs {
			t.procs[tgid].snapped = true // being killed: not a finding
			unix.Kill(tgid, unix.SIGKILL)
		}
	}
}

// letGo detaches from every thread, delivering any signal that was caught
// in flight.
func (t *tracer) letGo() {
	for tid := range t.threads {
		if t.isPending(tid) {
			continue
		}
		interrupt(tid)
	}
	for tid := range t.threads {
		sig := 0
		for _, p := range t.pending {
			if p.tid == tid && p.ws.Stopped() && ptraceEvent(p.ws) == 0 && p.ws.StopSignal() != syscallTrap {
				sig = int(p.ws.StopSignal())
			}
		}
		if !t.isPending(tid) {
			for {
				_, ws, err := wait4(tid)
				if err != nil || !ws.Stopped() {
					break
				}
				if ptraceEvent(ws) == eventStop {
					break
				}
				if ptraceEvent(ws) == 0 && ws.StopSignal() != syscallTrap {
					sig = int(ws.StopSignal()) // a signal arrived meanwhile: pass it on
					break
				}
				cont(tid, 0) // some other event: let it pass, wait for the interrupt
			}
		}
		detach(tid, sig)
	}
	t.threads = map[int]*thread{}
}

func (t *tracer) drain() {
	for {
		if _, _, err := wait4(-1); err != nil {
			return
		}
	}
}

func (t *tracer) handle(tid int, ws unix.WaitStatus) {
	th := t.threads[tid]
	if ws.Exited() || ws.Signaled() {
		if th != nil {
			t.reap(th, ws)
		}
		return
	}
	if !ws.Stopped() {
		return
	}
	if th == nil {
		// A new task can report its first stop before its parent's clone
		// event. Find its process from /proc.
		st, err := proc.ReadStatus(fmt.Sprintf("/proc/%d/status", tid))
		tgid := tid
		if err == nil && st.Tgid != 0 {
			tgid = st.Tgid
		}
		th = t.addThread(tid, tgid)
		th.fresh = true
	}
	sig := ws.StopSignal()
	switch ev := ptraceEvent(ws); {
	case sig == syscallTrap:
		t.onSyscallStop(th)
	case ev == unix.PTRACE_EVENT_SECCOMP:
		t.onSeccomp(th)
	case ev == unix.PTRACE_EVENT_FORK || ev == unix.PTRACE_EVENT_VFORK || ev == unix.PTRACE_EVENT_CLONE:
		t.onSpawn(th, ev)
	case ev == unix.PTRACE_EVENT_EXEC:
		t.onExec(th)
	case ev == unix.PTRACE_EVENT_EXIT:
		t.onExit(th)
	case ev == eventStop:
		t.onEventStop(th, sig)
	case ev == unix.PTRACE_EVENT_VFORK_DONE:
		t.resume(th, 0)
	default:
		t.onSignal(th, int(sig))
	}
}

func (t *tracer) resume(th *thread, sig int) error {
	if th.inSys {
		return toSyscall(th.tid, sig)
	}
	return cont(th.tid, sig)
}

func (t *tracer) onSeccomp(th *thread) {
	var si sysInfo
	if err := syscallInfo(th.tid, &si); err != nil || si.Op != infoSeccomp || th.ring == nil {
		t.resume(th, 0)
		return
	}
	s := sys.Lookup(int(si.Nr))
	ts := t.now()
	if th.ring.Enter(ts, int(si.Nr), si.Args) {
		if caps, ok := capture(t.memOf(th.tid), s, si.Args, 0, false, t.cfg.Geometry.MaxCap); ok {
			th.ring.Capture(caps)
		}
	}
	if s.Ret == sys.RVoid {
		// exit, exit_group, rt_sigreturn: no meaningful return to wait for.
		th.ring.Exit(ts, 0)
		cont(th.tid, 0)
		return
	}
	th.inSys, th.nr, th.args = true, int(si.Nr), si.Args
	toSyscall(th.tid, 0)
}

func (t *tracer) onSyscallStop(th *thread) {
	var si sysInfo
	if err := syscallInfo(th.tid, &si); err == nil && si.Op == infoExit && th.inSys && th.ring != nil {
		ret := int64(si.Nr)
		if caps, ok := capture(t.memOf(th.tid), sys.Lookup(th.nr), th.args, ret, true, t.cfg.Geometry.MaxCap); ok {
			th.ring.Capture(caps)
		}
		th.ring.Exit(t.now(), ret)
	}
	th.inSys = false
	cont(th.tid, 0)
}

func (t *tracer) onSpawn(th *thread, ev int) {
	child := int(eventMsg(th.tid))
	tgid := th.tgid
	isProc := ev != unix.PTRACE_EVENT_CLONE
	if st, err := proc.ReadStatus(fmt.Sprintf("/proc/%d/status", child)); err == nil && st.Tgid != 0 {
		tgid = st.Tgid
		isProc = tgid == child
	}
	if c := t.threads[child]; c == nil {
		c = t.addThread(child, tgid)
		c.fresh = true
	}
	if isProc && t.procs[child] != nil {
		t.procs[child].argv = proc.Cmdline(child)
	}
	if th.ring != nil {
		flag := uint64(0)
		if isProc {
			flag = 1
		}
		th.ring.Push(t.now(), event.ThreadStart, [6]uint64{uint64(child), 0, flag}, nil)
	}
	t.resume(th, 0)
}

func (t *tracer) onExec(th *thread) {
	former := int(eventMsg(th.tid))
	if former != th.tid {
		// A non-leader thread exec'd: it takes over the leader's tid, and
		// the old leader vanishes without an exit report.
		if old := t.threads[former]; old != nil {
			delete(t.threads, former)
			if th.ring != nil {
				t.procs[th.tgid].dead = append(t.procs[th.tgid].dead, th.ring)
			}
			old.tid = th.tid
			t.threads[th.tid] = old
			th = old
		}
	}
	// Threads other than the exec'ing one are gone with the old image.
	for tid, o := range t.threads {
		if o.tgid == th.tgid && tid != th.tid {
			delete(t.threads, tid)
		}
	}
	p := t.procs[th.tgid]
	p.argv = proc.Cmdline(th.tgid)
	p.snapped = false
	if th.ring != nil {
		exe := proc.Link(th.tgid, "exe")
		th.ring.Push(t.now(), event.Exec, [6]uint64{}, []byte(exe))
	}
	t.resume(th, 0)
}

func (t *tracer) onExit(th *thread) {
	th.exiting = true
	ts := t.now()
	status := unix.WaitStatus(eventMsg(th.tid))
	if th.ring != nil {
		code := status.ExitStatus()
		if status.Signaled() {
			code = -int(status.Signal())
		}
		th.ring.Push(ts, event.ThreadExit, [6]uint64{uint64(code)}, nil)
	}
	// Exit reports are about the program the user ran, and about the moment
	// it decided to end: the thread whose exit_group is ending it. A thread
	// leaving with exit(2), or killed by another's exit_group, is not that.
	p := t.procs[th.tgid]
	if p != nil && !p.snapped && status.Exited() && th.tgid == t.root {
		var regs unix.PtraceRegs
		code := status.ExitStatus()
		if (t.cfg.Policy == Always || (t.cfg.Policy == OnFailure && code != 0)) &&
			unix.PtraceGetRegs(th.tid, &regs) == nil && regs.Orig_rax == unix.SYS_EXIT_GROUP {
			t.snapshot(th, Exit, nil, int(status), ts)
		}
	}
	cont(th.tid, 0)
}

func (t *tracer) onEventStop(th *thread, sig unix.Signal) {
	if th.fresh {
		th.fresh = false
		t.resume(th, 0)
		return
	}
	switch sig {
	case unix.SIGSTOP, unix.SIGTSTP, unix.SIGTTIN, unix.SIGTTOU:
		// Group-stop (job control). LISTEN keeps it stopped until SIGCONT,
		// without us having to watch for it.
		listen(th.tid)
	default:
		t.resume(th, 0) // a leftover PTRACE_INTERRUPT
	}
}

func (t *tracer) onSignal(th *thread, sig int) {
	if sig == int(unix.SIGSTOP) && th.tgid == t.root && t.kicked.CompareAndSwap(true, false) {
		t.manualFrom(th) // our own wake-up call: snapshot, and swallow it
		return
	}
	ts := t.now()
	si, err := getSiginfo(th.tid)
	if err == nil && th.ring != nil {
		var who []byte
		if sys.FromUser(si.Code) && si.Pid() > 0 {
			who = []byte(proc.Comm(int(si.Pid()), int(si.Pid())))
		}
		th.ring.Push(ts, event.Signal, [6]uint64{uint64(sig), uint64(uint32(si.Code)),
			uint64(uint32(si.Pid())), uint64(si.UID()), si.Addr()}, who)
	}
	if t.fatal(th, sig) && !t.procs[th.tgid].snapped {
		s := si
		t.snapshot(th, Crash, &s, 0, ts)
	}
	t.resume(th, sig)
}

// fatal reports whether delivering sig will kill the process.
func (t *tracer) fatal(th *thread, sig int) bool {
	d := sys.Default(sig)
	if d != sys.DispTerm && d != sys.DispCore {
		return false
	}
	st, err := proc.ReadStatus(fmt.Sprintf("/proc/%d/task/%d/status", th.tgid, th.tid))
	if err != nil {
		return true
	}
	if sys.Synchronous(sig) {
		// A blocked or ignored synchronous fault is forced to its default action.
		blocked := st.SigBlk&(1<<(sig-1)) != 0
		return blocked || st.Ignored(sig) || !st.Handled(sig)
	}
	return !st.Handled(sig) && !st.Ignored(sig)
}

func (t *tracer) reap(th *thread, ws unix.WaitStatus) {
	delete(t.threads, th.tid)
	p := t.procs[th.tgid]
	if p != nil && th.ring != nil {
		th.ring.Exited = true
		p.dead = append(p.dead, th.ring)
		if len(p.dead) > t.cfg.KeepDeadThreads {
			p.dead = p.dead[len(p.dead)-t.cfg.KeepDeadThreads:]
		}
	}
	if th.tid == t.root {
		t.res.Status = ws
		// A root process that died without a catchable signal (SIGKILL, OOM)
		// still gets a report: history only, no live state.
		if ws.Signaled() && p != nil && !p.snapped && ws.Signal() != unix.SIGINT {
			s := &Snapshot{Reason: Killed, Pid: th.tgid, TID: th.tid, Mono: t.now(), Wall: time.Now(),
				Argv: p.argv, ExitCode: int(ws)}
			s.Events = t.history(th.tgid)
			p.snapped = true
			t.res.Snapshots = append(t.res.Snapshots, s)
		}
	}
	for _, o := range t.threads {
		if o.tgid == th.tgid {
			return
		}
	}
	delete(t.procs, th.tgid) // whole process gone: release its history
}

func (t *tracer) history(tgid int) []event.Event {
	if !t.cfg.Record {
		return nil
	}
	var rings []*event.Ring
	if p := t.procs[tgid]; p != nil {
		rings = append(rings, p.dead...)
	}
	for _, o := range t.threads {
		if o.tgid == tgid && o.ring != nil {
			rings = append(rings, o.ring)
		}
	}
	return event.Merge(rings)
}

// snapshot freezes every thread of th's process, collects its state, hands
// it to cfg.Frozen, and lets the threads go again.
func (t *tracer) snapshot(th *thread, why Reason, si *Siginfo, exitStatus int, mono uint64) {
	tgid := th.tgid
	p := t.procs[tgid]
	p.snapped = true
	s := &Snapshot{Reason: why, Pid: tgid, TID: th.tid, Signal: si, ExitCode: exitStatus,
		Mono: mono, Wall: time.Now(), Mem: t.memOf(th.tid)}

	var others []*thread
	for _, o := range t.threads {
		if o.tgid == tgid && o != th && !o.exiting && !t.isPending(o.tid) {
			others = append(others, o)
		}
	}
	interrupted := map[int]bool{}
	for _, o := range others {
		if interrupt(o.tid) == nil {
			interrupted[o.tid] = true
		}
	}
	// Wait for the interrupted threads to stop, with a deadline: a thread in
	// an uninterruptible wait (a vfork parent whose child is parked in one
	// of our own stops, say) cannot stop, and must not hang the tracer.
	stopped := map[int]bool{th.tid: true}
	waiting := map[int]bool{}
	for _, o := range others {
		if interrupted[o.tid] {
			waiting[o.tid] = true
		}
	}
	for deadline := time.Now().Add(250 * time.Millisecond); len(waiting) > 0 && time.Now().Before(deadline); {
		progress := false
		for tid := range waiting {
			var ws unix.WaitStatus
			p, err := unix.Wait4(tid, &ws, unix.WALL|unix.WNOHANG, nil)
			if p == 0 && err == nil {
				continue
			}
			progress = true
			delete(waiting, tid)
			if err != nil {
				continue
			}
			if ws.Stopped() {
				stopped[tid] = true
			}
			if !(ws.Stopped() && ptraceEvent(ws) == eventStop) {
				// Some other stop (or an exit) won the race with our interrupt:
				// handle it after the snapshot. The interrupt stays pending and
				// surfaces later as a stray PTRACE_EVENT_STOP.
				t.pending = append(t.pending, stop{tid, ws})
				interrupted[tid] = false
			}
		}
		if !progress {
			time.Sleep(200 * time.Microsecond)
		}
	}
	for tid := range waiting {
		interrupted[tid] = false // still running: it will report its stop later
		if th := t.threads[tid]; th != nil {
			th.fresh = false
		}
	}
	for _, pd := range t.pending {
		stopped[pd.tid] = stopped[pd.tid] || pd.ws.Stopped()
	}

	// Process-wide state, read through the triggering thread (see memOf).
	via := th.tid
	s.Argv = proc.Cmdline(via)
	s.Exe = proc.Link(via, "exe")
	s.Cwd = proc.Link(via, "cwd")
	s.Status, _ = proc.ReadStatus(fmt.Sprintf("/proc/%d/status", via))
	s.Maps, _ = proc.ReadMaps(via)
	s.FDs = proc.FDs(via)
	if len(s.Argv) == 0 {
		s.Argv = t.procs[tgid].argv
	}
	tids := []int{th.tid}
	for _, o := range others {
		tids = append(tids, o.tid)
	}
	sort.Ints(tids[1:])
	for _, tid := range tids {
		ts := Thread{TID: tid, Comm: proc.Comm(tgid, tid), Trigger: tid == th.tid}
		if st, err := proc.ReadStatus(fmt.Sprintf("/proc/%d/task/%d/status", tgid, tid)); err == nil {
			ts.State = strings.TrimSpace(st.State)
		}
		if stopped[tid] && unix.PtraceGetRegs(tid, &ts.Regs) == nil {
			ts.RegsOK = true
		}
		s.Threads = append(s.Threads, ts)
	}
	s.Events = t.history(tgid)
	if t.cfg.Frozen != nil {
		// A bug in the analysis must not take the traced program down with
		// faultline: report it and carry on with what was captured.
		func() {
			defer func() {
				if r := recover(); r != nil {
					fmt.Fprintf(os.Stderr, "faultline: internal error while capturing pid %d: %v\n", tgid, r)
				}
			}()
			t.cfg.Frozen(s)
		}()
	}
	s.Mem = nil
	t.res.Snapshots = append(t.res.Snapshots, s)

	for _, o := range others {
		if interrupted[o.tid] {
			t.resume(o, 0)
		}
	}
}

func (t *tracer) isPending(tid int) bool {
	for _, p := range t.pending {
		if p.tid == tid {
			return true
		}
	}
	return false
}
