package main

import (
	"errors"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/cilium/ebpf/ringbuf"

	"github.com/zxan/faultline/internal/bpfrec"
	"github.com/zxan/faultline/internal/event"
	"github.com/zxan/faultline/internal/forensic"
	"github.com/zxan/faultline/internal/report"
	"github.com/zxan/faultline/internal/sys"
)

// Signals that end a process with a core dump: the crashes.
var coreSignals = []string{"SIGSEGV", "SIGBUS", "SIGFPE", "SIGILL", "SIGABRT", "SIGTRAP", "SIGSYS", "SIGQUIT", "SIGXCPU", "SIGXFSZ"}

func cmdWatch(args []string) error {
	fs := flag.NewFlagSet("watch", flag.ContinueOnError)
	var (
		out     outputFlags
		dir     = fs.String("dir", "", "directory for reports (default: /var/lib/faultline as root, else $XDG_STATE_HOME/faultline)")
		signals = fs.String("signals", "core", "fatal signals to report: core (crashes), or a list like 'core,SIGKILL,SIGTERM'")
		cgroup  = fs.String("cgroup", "", "only record processes in this cgroup2 directory (e.g. /sys/fs/cgroup/system.slice/nginx.service)")
		threads = fs.Int("threads", 1024, "thread rings kept system-wide (preallocated; least recently used evicted)")
		ring    = fs.Int("ring", 256, "events kept per thread (power of two)")
		verbose = fs.Bool("v", false, "print each full report, not one line per crash")
	)
	out.register(fs)
	fs.Usage = func() {
		fmt.Fprint(os.Stderr, "Usage: faultline watch [flags]\n\nRecord every process on the system and report each one that crashes.\nNeeds root (or CAP_BPF and CAP_PERFMON).\n\nFlags:\n")
		fs.PrintDefaults()
	}
	if err := fs.Parse(args); err != nil {
		return nil
	}
	if err := bpfrec.Supported(); err != nil {
		return fmt.Errorf("watch: %w", err)
	}
	var mask uint64
	for _, name := range strings.Split(*signals, ",") {
		names := []string{strings.TrimSpace(name)}
		if names[0] == "core" {
			names = coreSignals
		}
		for _, n := range names {
			if !strings.HasPrefix(n, "SIG") {
				n = "SIG" + strings.ToUpper(n)
			}
			sig := sys.SignalNumber(n)
			if sig == 0 {
				return fmt.Errorf("watch: unknown signal %q", n)
			}
			mask |= 1 << sig
		}
	}
	if *dir == "" {
		*dir = stateDir()
		if os.Geteuid() == 0 && os.Getenv("XDG_STATE_HOME") == "" {
			*dir = "/var/lib/faultline"
		}
	}
	geo := event.Geometry{Events: *ring, Arena: 16384, MaxCap: bpfrec.Cap}
	rec, err := bpfrec.Load(bpfrec.Options{Geometry: geo, Threads: *threads, WatchAll: true,
		Watch: &bpfrec.Watch{Signals: mask, Cgroup: *cgroup}})
	if err != nil {
		return err
	}
	defer rec.Close()
	rd, err := rec.Crashes()
	if err != nil {
		return err
	}
	stop := make(chan os.Signal, 1)
	signal.Notify(stop, syscall.SIGINT, syscall.SIGTERM)
	go func() { <-stop; rd.Close() }()

	scope := "every process"
	if *cgroup != "" {
		scope = "processes in " + *cgroup
	}
	fmt.Fprintf(os.Stderr, "faultline: recording %s (%d events/thread, %d threads, %d MiB); reports go to %s\n",
		scope, geo.Events, *threads, geo.Size()**threads>>20, *dir)

	sess := forensic.NewSession(report.Recorder{Backend: "ebpf", RingEvents: geo.Events, Syscalls: "all"})
	defer sess.Cache.Close()
	for {
		rr, err := rd.Read()
		if err != nil {
			if errors.Is(err, ringbuf.ErrClosed) {
				return nil
			}
			return err
		}
		c, err := bpfrec.ParseCrash(rr.RawSample)
		if err != nil {
			fmt.Fprintln(os.Stderr, "faultline:", err)
			continue
		}
		rings, _ := rec.Rings(int(c.Tgid))
		snap := forensic.FromCrash(c, rings)
		sess.Frozen(snap)
		r := sess.Report(snap)
		r.Recorder.Notes = append(r.Recorder.Notes, "captured system-wide by faultline watch")
		file, serr := saveReport(*dir, r)
		if *verbose {
			out.render(r)
		}
		summary := r.Headline()
		if len(r.Findings) > 0 {
			summary += ": " + r.Findings[0].Title
		}
		if serr != nil {
			fmt.Printf("%s  %s  (not saved: %v)\n", time.Now().Format(time.RFC3339), summary, serr)
		} else {
			fmt.Printf("%s  %s  → %s\n", time.Now().Format(time.RFC3339), summary, file)
		}
	}
}
