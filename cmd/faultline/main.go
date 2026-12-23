// Command faultline is a flight recorder for native Linux processes: it
// records what a program does, and when the program crashes (or fails), it
// explains what happened from the recorded history and the frozen process.
package main

import (
	"errors"
	"flag"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"golang.org/x/sys/unix"

	"github.com/zxan/faultline/internal/bpfrec"
	"github.com/zxan/faultline/internal/event"
	"github.com/zxan/faultline/internal/forensic"
	"github.com/zxan/faultline/internal/ptrace"
	"github.com/zxan/faultline/internal/report"
	"github.com/zxan/faultline/internal/sys"
)

var version = "0.1.0-dev"

const usage = `faultline — a flight recorder for native Linux processes

Usage:
  faultline run [flags] [--] PROGRAM [ARGS...]   record PROGRAM; explain how it ended
  faultline watch [flags]                        record every process; report each crash (root)
  faultline show [flags] [REPORT.json]           render a saved report (default: the latest)
  faultline version

Run 'faultline run -h' or 'faultline show -h' for flags.
`

func main() {
	if len(os.Args) < 2 {
		fmt.Fprint(os.Stderr, usage)
		os.Exit(2)
	}
	var err error
	code := 0
	switch os.Args[1] {
	case "run":
		code, err = cmdRun(os.Args[2:])
	case "show":
		err = cmdShow(os.Args[2:])
	case "watch":
		err = cmdWatch(os.Args[2:])
	case "version", "--version":
		fmt.Println("faultline", version)
	case "-h", "--help", "help":
		fmt.Print(usage)
	default:
		fmt.Fprintf(os.Stderr, "faultline: unknown command %q\n\n%s", os.Args[1], usage)
		code = 2
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "faultline:", err)
		if code == 0 {
			code = 1
		}
	}
	os.Exit(code)
}

type outputFlags struct {
	format string
	color  string
	width  int
	events int
}

func (o *outputFlags) register(fs *flag.FlagSet) {
	fs.StringVar(&o.format, "format", "text", "report format: text (on stderr), json or html (on stdout)")
	fs.StringVar(&o.color, "color", "auto", "colorize text: auto, always, never")
	fs.IntVar(&o.width, "width", 0, "text width (default: terminal width)")
	fs.IntVar(&o.events, "events", 24, "events to show in the text report")
}

func (o *outputFlags) render(r *report.Report) error {
	switch o.format {
	case "json":
		return r.WriteJSON(os.Stdout)
	case "html":
		return r.WriteHTML(os.Stdout)
	case "text":
		color := o.color == "always" || (o.color == "auto" && isTTY(2) && os.Getenv("NO_COLOR") == "")
		width := o.width
		if width == 0 {
			width = termWidth(2)
		}
		return r.WriteText(os.Stderr, report.TextOptions{Color: color, Width: width, Events: o.events})
	}
	return fmt.Errorf("unknown format %q", o.format)
}

func cmdRun(args []string) (int, error) {
	fs := flag.NewFlagSet("run", flag.ContinueOnError)
	var (
		out      outputFlags
		when     = fs.String("report", "fail", "when to report: crash, fail (crash or nonzero exit), always")
		backend  = fs.String("backend", "auto", "recorder: auto (ebpf when privileged, else ptrace), ebpf, ptrace")
		syscalls = fs.String("syscalls", "", "syscalls to record: default, all, none, or a list like 'default,+futex,-read' (default: all for ebpf, default for ptrace)")
		ring     = fs.Int("ring", 0, "events kept per thread, a power of two (default: 512 ebpf, 1024 ptrace)")
		capture  = fs.Int("capture", 256, "bytes of each payload (paths, buffers) to keep (ptrace; ebpf always keeps 256)")
		save     = fs.String("save", "", "directory for JSON reports (default: $XDG_STATE_HOME/faultline)")
		quiet    = fs.Bool("q", false, "do not print the report; only save it")
	)
	out.register(fs)
	fs.Usage = func() {
		fmt.Fprint(os.Stderr, "Usage: faultline run [flags] [--] PROGRAM [ARGS...]\n\nFlags:\n")
		fs.PrintDefaults()
	}
	if err := fs.Parse(args); err != nil {
		return 2, nil
	}
	argv := fs.Args()
	if len(argv) == 0 {
		fs.Usage()
		return 2, nil
	}
	policy, ok := map[string]ptrace.Policy{"crash": ptrace.OnCrash, "fail": ptrace.OnFailure, "always": ptrace.Always}[*when]
	if !ok {
		return 2, fmt.Errorf("bad -report %q", *when)
	}
	useBPF := false
	switch *backend {
	case "ebpf":
		if err := bpfrec.Supported(); err != nil {
			return 1, fmt.Errorf("ebpf backend: %w", err)
		}
		useBPF = true
	case "auto":
		useBPF = bpfrec.Supported() == nil
	case "ptrace":
	default:
		return 2, fmt.Errorf("bad -backend %q", *backend)
	}
	spec := *syscalls
	if spec == "" {
		spec = map[bool]string{true: "all", false: "default"}[useBPF]
	}
	trace, err := parseSyscalls(spec)
	if err != nil {
		return 2, err
	}
	path, err := exec.LookPath(argv[0])
	if err != nil {
		return 127, err
	}

	var geo event.Geometry
	if useBPF {
		geo = bpfrec.DefaultGeometry
		if *ring > 0 {
			geo.Events = *ring
			geo.Arena = 8192
		}
	} else {
		n := *ring
		if n == 0 {
			n = 1024
		}
		geo = event.Geometry{Events: n, Arena: nextPow2(n * 64), MaxCap: *capture}
	}
	rec := report.Recorder{Backend: "ptrace", RingEvents: geo.Events, Syscalls: "none"}
	if trace != nil {
		rec.Syscalls = forensic.Describe(trace)
	} else {
		rec.Backend = "none"
	}
	sess := forensic.NewSession(rec)
	defer sess.Cache.Close()
	cfg := ptrace.Config{Geometry: geo, Record: trace != nil, Trace: trace, Policy: policy, Frozen: sess.Frozen}
	if useBPF && trace != nil {
		br, err := bpfrec.Load(bpfrec.Options{Geometry: geo, Trace: trace})
		if err != nil {
			return 1, err
		}
		defer br.Close()
		sess.Recorder.Backend = "ebpf"
		cfg.Record = false // ptrace only freezes; the kernel records
		cfg.Started = br.Track
		cfg.Frozen = func(snap *ptrace.Snapshot) {
			if rings, err := br.Rings(snap.Pid); err == nil {
				snap.Events = event.Merge(rings)
			}
			sess.Frozen(snap)
		}
	}
	res, err := ptrace.Run(cfg, append([]string{path}, argv[1:]...), &os.ProcAttr{
		Files: []*os.File{os.Stdin, os.Stdout, os.Stderr}, Env: os.Environ()})
	if err != nil {
		return 1, err
	}

	dir := *save
	if dir == "" {
		dir = stateDir()
	}
	for _, snap := range res.Snapshots {
		r := sess.Report(snap)
		file, serr := saveReport(dir, r)
		if !*quiet {
			if err := out.render(r); err != nil {
				return 1, err
			}
		}
		switch {
		case serr != nil:
			fmt.Fprintf(os.Stderr, "faultline: could not save report: %v\n", serr)
		case !*quiet && out.format == "text":
			fmt.Fprintf(os.Stderr, "\n  report saved to %s\n", file)
		}
	}
	return exitCode(res.Status), nil
}

func exitCode(ws unix.WaitStatus) int {
	switch {
	case ws.Exited():
		return ws.ExitStatus()
	case ws.Signaled():
		return 128 + int(ws.Signal())
	}
	return 1
}

// parseSyscalls turns a selection spec into a per-number table; nil means
// record nothing.
func parseSyscalls(spec string) ([]bool, error) {
	var t []bool
	for _, part := range strings.Split(spec, ",") {
		part = strings.TrimSpace(part)
		switch {
		case part == "":
		case part == "none":
			t = nil
		case part == "default":
			t = ptrace.DefaultTrace()
		case part == "all":
			t = make([]bool, sys.Max)
			for i := range t {
				t[i] = true
			}
		case part[0] == '+' || part[0] == '-':
			nr := sys.Number(part[1:])
			if nr < 0 {
				return nil, fmt.Errorf("unknown syscall %q", part[1:])
			}
			if t == nil {
				t = make([]bool, sys.Max)
			}
			t[nr] = part[0] == '+'
		default:
			nr := sys.Number(part)
			if nr < 0 {
				return nil, fmt.Errorf("unknown syscall or set %q", part)
			}
			if t == nil {
				t = make([]bool, sys.Max)
			}
			t[nr] = true
		}
	}
	return t, nil
}

func nextPow2(n int) int {
	p := 1
	for p < n {
		p <<= 1
	}
	return p
}

func stateDir() string {
	if d := os.Getenv("XDG_STATE_HOME"); d != "" {
		return filepath.Join(d, "faultline")
	}
	home, _ := os.UserHomeDir()
	return filepath.Join(home, ".local", "state", "faultline")
}

func saveReport(dir string, r *report.Report) (string, error) {
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return "", err
	}
	name := "process"
	if len(r.Process.Argv) > 0 {
		name = filepath.Base(r.Process.Argv[0])
	}
	file := filepath.Join(dir, fmt.Sprintf("%s-%s-%d.json", r.Trigger.Time.Format("20060102-150405"), name, r.Process.Pid))
	f, err := os.Create(file)
	if err != nil {
		return "", err
	}
	defer f.Close()
	return file, r.WriteJSON(f)
}

func cmdShow(args []string) error {
	fs := flag.NewFlagSet("show", flag.ContinueOnError)
	var out outputFlags
	out.register(fs)
	fs.Usage = func() {
		fmt.Fprint(os.Stderr, "Usage: faultline show [flags] [REPORT.json]\n\nFlags:\n")
		fs.PrintDefaults()
	}
	if err := fs.Parse(args); err != nil {
		return nil
	}
	file := fs.Arg(0)
	if file == "" {
		var err error
		if file, err = latest(stateDir()); err != nil {
			return err
		}
	}
	f, err := os.Open(file)
	if err != nil {
		return err
	}
	defer f.Close()
	r, err := report.Read(f)
	if err != nil {
		return err
	}
	return out.render(r)
}

func latest(dir string) (string, error) {
	ents, err := os.ReadDir(dir)
	if err != nil {
		return "", fmt.Errorf("no saved reports in %s", dir)
	}
	type fi struct {
		path string
		t    time.Time
	}
	var all []fi
	for _, e := range ents {
		if info, err := e.Info(); err == nil && strings.HasSuffix(e.Name(), ".json") {
			all = append(all, fi{filepath.Join(dir, e.Name()), info.ModTime()})
		}
	}
	if len(all) == 0 {
		return "", errors.New("no saved reports in " + dir)
	}
	sort.Slice(all, func(i, j int) bool { return all[i].t.After(all[j].t) })
	return all[0].path, nil
}

func isTTY(fd int) bool {
	_, err := unix.IoctlGetTermios(fd, unix.TCGETS)
	return err == nil
}

func termWidth(fd int) int {
	if ws, err := unix.IoctlGetWinsize(fd, unix.TIOCGWINSZ); err == nil && ws.Col >= 60 {
		return int(ws.Col)
	}
	return 100
}
