package main

import (
	"flag"
	"fmt"
	"os"
	"time"

	"github.com/zxan/faultline/internal/bpfrec"
	"github.com/zxan/faultline/internal/event"
	"github.com/zxan/faultline/internal/forensic"
	"github.com/zxan/faultline/internal/ptrace"
	"github.com/zxan/faultline/internal/report"
)

// traceFlags are the flags shared by run and attach.
type traceFlags struct {
	out      outputFlags
	when     string
	backend  string
	syscalls string
	ring     int
	capture  int
	save     string
	quiet    bool
	timeout  time.Duration
}

func (f *traceFlags) register(fs *flag.FlagSet) {
	fs.StringVar(&f.when, "report", "fail", "when to report: crash, fail (crash or nonzero exit), always")
	fs.StringVar(&f.backend, "backend", "auto", "recorder: auto (ebpf when privileged, else ptrace), ebpf, ptrace")
	fs.StringVar(&f.syscalls, "syscalls", "", "syscalls to record: default, all, none, or a list like 'default,+futex,-read' (default: all for ebpf, default for ptrace)")
	fs.IntVar(&f.ring, "ring", 0, "events kept per thread, a power of two (default: 1024)")
	fs.IntVar(&f.capture, "capture", 256, "bytes of each payload (paths, buffers) to keep (ptrace; ebpf always keeps 256)")
	fs.StringVar(&f.save, "save", "", "directory for JSON reports (default: $XDG_STATE_HOME/faultline)")
	fs.BoolVar(&f.quiet, "q", false, "do not print the report; only save it")
	if fs.Name() == "run" {
		fs.DurationVar(&f.timeout, "timeout", 0, "if the program is still running after this long, report what every thread is doing, then kill it (exit 124)")
	}
	f.out.register(fs)
}

// tracing is a configured trace: the ptrace config, the report session,
// and the eBPF recorder when one is used.
type tracing struct {
	f    *traceFlags
	cfg  ptrace.Config
	sess *forensic.Session
	br   *bpfrec.Recorder
}

// setup picks the backend and builds the configuration. canRecord is false
// for attach, where ptrace must not record (see ptrace.Attach).
func (f *traceFlags) setup(canRecord bool) (*tracing, int, error) {
	policy, ok := map[string]ptrace.Policy{"crash": ptrace.OnCrash, "fail": ptrace.OnFailure, "always": ptrace.Always}[f.when]
	if !ok {
		return nil, 2, fmt.Errorf("bad -report %q", f.when)
	}
	useBPF := false
	switch f.backend {
	case "ebpf":
		if err := bpfrec.Supported(); err != nil {
			return nil, 1, fmt.Errorf("ebpf backend: %w", err)
		}
		useBPF = true
	case "auto":
		useBPF = bpfrec.Supported() == nil
	case "ptrace":
	default:
		return nil, 2, fmt.Errorf("bad -backend %q", f.backend)
	}
	spec := f.syscalls
	if spec == "" {
		spec = map[bool]string{true: "all", false: "default"}[useBPF]
	}
	trace, err := parseSyscalls(spec)
	if err != nil {
		return nil, 2, err
	}
	if !useBPF && !canRecord {
		trace = nil
	}
	var geo event.Geometry
	if useBPF {
		geo = bpfrec.DefaultGeometry
		if f.ring > 0 {
			geo.Events = f.ring
		}
	} else {
		n := f.ring
		if n == 0 {
			n = 1024
		}
		geo = event.Geometry{Events: n, Arena: nextPow2(n * 64), MaxCap: f.capture}
	}
	rec := report.Recorder{Backend: "ptrace", RingEvents: geo.Events, Syscalls: "none"}
	if trace != nil {
		rec.Syscalls = forensic.Describe(trace)
	} else {
		rec.Backend = "none"
	}
	t := &tracing{f: f, sess: forensic.NewSession(rec)}
	t.cfg = ptrace.Config{Geometry: geo, Record: trace != nil, Trace: trace, Policy: policy, Frozen: t.sess.Frozen}
	if useBPF && trace != nil {
		br, err := bpfrec.Load(bpfrec.Options{Geometry: geo, Trace: trace})
		if err != nil {
			return nil, 1, err
		}
		t.br = br
		t.sess.Recorder.Backend = "ebpf"
		t.cfg.Record = false // ptrace only freezes; the kernel records
		t.cfg.Started = br.Track
		t.cfg.Frozen = func(snap *ptrace.Snapshot) {
			t.history(snap)
			t.sess.Frozen(snap)
		}
	}
	return t, 0, nil
}

func (t *tracing) history(snap *ptrace.Snapshot) {
	if t.br == nil {
		return
	}
	if rings, err := t.br.Rings(snap.Pid); err == nil {
		snap.Events = event.Merge(rings)
	}
}

func (t *tracing) close() {
	if t.br != nil {
		t.br.Close()
	}
	t.sess.Cache.Close()
}

// finish writes a report for each snapshot.
func (t *tracing) finish(res *ptrace.Result) error {
	dir := t.f.save
	if dir == "" {
		dir = stateDir()
	}
	for _, snap := range res.Snapshots {
		if snap.Reason == ptrace.Killed && snap.Events == nil {
			t.history(snap) // nothing to freeze, but the kernel kept the rings
		}
		r, err := t.report(snap)
		if err != nil {
			fmt.Fprintln(os.Stderr, "faultline:", err)
			continue
		}
		file, serr := saveReport(dir, r)
		if !t.f.quiet {
			if err := t.f.out.render(r); err != nil {
				return err
			}
		}
		switch {
		case serr != nil:
			fmt.Fprintf(os.Stderr, "faultline: could not save report: %v\n", serr)
		case !t.f.quiet && t.f.out.format == "text":
			fmt.Fprintf(os.Stderr, "\n  report saved to %s\n", file)
		}
	}
	return nil
}

// report builds a report, containing any internal panic to this snapshot.
func (t *tracing) report(snap *ptrace.Snapshot) (r *report.Report, err error) {
	defer func() {
		if p := recover(); p != nil {
			err = fmt.Errorf("internal error while reporting on pid %d: %v", snap.Pid, p)
		}
	}()
	return t.sess.Report(snap), nil
}
