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
	"os/signal"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"syscall"
	"time"

	"golang.org/x/sys/unix"

	"github.com/zxan/faultline/internal/proc"
	"github.com/zxan/faultline/internal/ptrace"
	"github.com/zxan/faultline/internal/report"
	"github.com/zxan/faultline/internal/sys"
)

var version = "0.1.0-dev"

const usage = `faultline — a flight recorder for native Linux processes

Usage:
  faultline run [flags] [--] PROGRAM [ARGS...]   record PROGRAM; explain how it ended
  faultline attach [flags] PID                   watch a running process; explain how it ends
  faultline snapshot [flags] PID                 what is every thread of a running process doing?
  faultline watch [flags]                        record every process; report each crash (root)
  faultline show [flags] [REPORT.json]           render a saved report (default: the latest)
  faultline doctor                               check what works on this machine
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
	case "attach":
		code, err = cmdAttach(os.Args[2:])
	case "snapshot":
		err = cmdSnapshot(os.Args[2:])
	case "doctor":
		err = cmdDoctor()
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
	var tf traceFlags
	tf.register(fs)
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
	path, err := exec.LookPath(argv[0])
	if err != nil {
		return 127, err
	}
	tr, code, err := tf.setup(true)
	if err != nil {
		return code, err
	}
	defer tr.close()
	timedOut := false
	if tf.timeout > 0 {
		snap := make(chan struct{}, 1)
		time.AfterFunc(tf.timeout, func() { timedOut = true; snap <- struct{}{} })
		tr.cfg.Snap, tr.cfg.AfterSnap, tr.cfg.SnapNote = snap, ptrace.Kill, "timeout"
	}
	res, err := ptrace.Run(tr.cfg, append([]string{path}, argv[1:]...), &os.ProcAttr{
		Files: []*os.File{os.Stdin, os.Stdout, os.Stderr}, Env: os.Environ()})
	if err != nil {
		return 1, err
	}
	if err := tr.finish(res); err != nil {
		return 1, err
	}
	if timedOut {
		return 124, nil // as timeout(1)
	}
	return exitCode(res.Status), nil
}

func cmdSnapshot(args []string) error {
	fs := flag.NewFlagSet("snapshot", flag.ContinueOnError)
	var tf traceFlags
	tf.register(fs)
	fs.Usage = func() {
		fmt.Fprint(os.Stderr, "Usage: faultline snapshot [flags] PID\n\nFreeze a running process for a moment and report what every thread is doing:\nwhere it is, which syscall it is blocked in, which lock it waits for and\nwho holds it (deadlocks are detected). The process then continues.\n\nFlags:\n")
		fs.PrintDefaults()
	}
	if err := fs.Parse(args); err != nil {
		return nil
	}
	pid, err := strconv.Atoi(fs.Arg(0))
	if err != nil || pid <= 0 {
		fs.Usage()
		return nil
	}
	tf.backend = "ptrace" // a snapshot reads state, not history
	tr, _, err := tf.setup(false)
	if err != nil {
		return err
	}
	defer tr.close()
	snap := make(chan struct{}, 1)
	snap <- struct{}{}
	tr.cfg.Snap, tr.cfg.AfterSnap, tr.cfg.SnapNote = snap, ptrace.LetGo, "snapshot"
	res, err := ptrace.Attach(tr.cfg, pid)
	if err != nil {
		return err
	}
	return tr.finish(res)
}

func cmdAttach(args []string) (int, error) {
	fs := flag.NewFlagSet("attach", flag.ContinueOnError)
	var tf traceFlags
	tf.register(fs)
	fs.Usage = func() {
		fmt.Fprint(os.Stderr, "Usage: faultline attach [flags] PID\n\nWatch a running process until it exits (or ^C, which detaches cleanly).\nCrashes are always caught; history needs the eBPF backend (root).\n\nFlags:\n")
		fs.PrintDefaults()
	}
	if err := fs.Parse(args); err != nil {
		return 2, nil
	}
	pid, err := strconv.Atoi(fs.Arg(0))
	if err != nil || pid <= 0 {
		fs.Usage()
		return 2, nil
	}
	tr, code, err := tf.setup(false)
	if err != nil {
		return code, err
	}
	defer tr.close()
	if tr.br == nil {
		fmt.Fprintln(os.Stderr, "faultline: no eBPF recorder (needs root): crashes will be caught, but without history")
	}
	detach := make(chan struct{})
	stop := make(chan os.Signal, 1)
	signal.Notify(stop, os.Interrupt, syscall.SIGTERM)
	go func() { <-stop; close(detach) }()
	tr.cfg.Detach = detach
	fmt.Fprintf(os.Stderr, "faultline: attached to %d (%s); ^C to detach\n", pid, strings.Join(proc.Cmdline(pid), " "))
	res, err := ptrace.Attach(tr.cfg, pid)
	if err != nil {
		return 1, err
	}
	return 0, tr.finish(res)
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
