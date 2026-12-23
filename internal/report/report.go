// Package report defines faultline's crash report: a self-contained,
// versioned JSON document, and the renderers that turn it into text or HTML.
// Everything downstream of capture (analysis, rendering, `faultline show`)
// works from this model alone.
package report

import (
	"encoding/json"
	"fmt"
	"io"
	"strconv"
	"time"
)

// Schema identifies the report format. Bump on incompatible changes.
const Schema = "faultline.report/v1"

// Hex is a uint64 that marshals as a "0x..." string (JSON numbers lose
// precision above 2^53).
type Hex uint64

func (h Hex) MarshalJSON() ([]byte, error) { return json.Marshal(h.String()) }

func (h *Hex) UnmarshalJSON(b []byte) error {
	var s string
	if err := json.Unmarshal(b, &s); err != nil {
		return err
	}
	v, err := strconv.ParseUint(s, 0, 64)
	*h = Hex(v)
	return err
}

func (h Hex) String() string { return "0x" + strconv.FormatUint(uint64(h), 16) }

// Report is one process's forensic record.
type Report struct {
	Schema   string    `json:"schema"`
	Tool     string    `json:"tool"`
	Trigger  Trigger   `json:"trigger"`
	Process  Process   `json:"process"`
	Recorder Recorder  `json:"recorder"`
	Findings []Finding `json:"findings"`
	Threads  []Thread  `json:"threads"`
	Events   []Event   `json:"events"`
	FDs      []FD      `json:"fds,omitempty"`
	Maps     []Mapping `json:"maps,omitempty"`
	// Output is the tail of what the process wrote to stdout/stderr, as
	// reconstructed from captured write payloads.
	Output []Output `json:"output,omitempty"`
}

// Trigger is why the report exists.
type Trigger struct {
	Kind     string    `json:"kind"` // "signal", "exit", "killed", "hang"
	Signal   string    `json:"signal,omitempty"`
	SigNo    int       `json:"signo,omitempty"`
	Code     string    `json:"code,omitempty"` // si_code name, e.g. SEGV_MAPERR
	CodeNum  int32     `json:"code_num,omitempty"`
	Addr     *Hex      `json:"addr,omitempty"` // fault address (synchronous signals)
	Sender   *Sender   `json:"sender,omitempty"`
	ExitCode *int      `json:"exit_code,omitempty"`
	TID      int       `json:"tid"`
	Time     time.Time `json:"time"`
	// Instruction is the faulting instruction, disassembled, when known.
	Instruction string `json:"instruction,omitempty"`
}

// Sender identifies the process that sent a signal.
type Sender struct {
	Pid  int    `json:"pid"`
	UID  int    `json:"uid"`
	Comm string `json:"comm,omitempty"`
}

// Process describes the process.
type Process struct {
	Pid     int      `json:"pid"`
	Exe     string   `json:"exe,omitempty"`
	Argv    []string `json:"argv,omitempty"`
	Cwd     string   `json:"cwd,omitempty"`
	UID     int      `json:"uid"`
	BuildID string   `json:"build_id,omitempty"`
}

// Recorder describes how the history was collected.
type Recorder struct {
	Backend string `json:"backend"` // "ptrace", "ebpf", "none"
	// Window is the time span the recorded events cover.
	WindowNs   int64    `json:"window_ns"`
	RingEvents int      `json:"ring_events"`
	Syscalls   string   `json:"syscalls"` // which syscalls were recorded
	Notes      []string `json:"notes,omitempty"`
}

// Basis says where a finding comes from.
const (
	Observed = "observed" // read directly from the process or kernel
	Inferred = "inferred" // a heuristic conclusion; check it
)

// Finding is one statement the analyzer makes.
type Finding struct {
	ID     string `json:"id"`    // stable rule identifier, e.g. "segv.null"
	Kind   string `json:"kind"`  // "fault", "cause", "context"
	Basis  string `json:"basis"` // Observed or Inferred
	Title  string `json:"title"`
	Detail string `json:"detail,omitempty"`
	Events []int  `json:"events,omitempty"` // indices into Report.Events
	Score  int    `json:"score,omitempty"`  // ordering among causes; higher first
}

// Thread is one thread's state at the trigger.
type Thread struct {
	TID       int            `json:"tid"`
	Name      string         `json:"name,omitempty"`
	State     string         `json:"state,omitempty"`
	Trigger   bool           `json:"trigger,omitempty"`
	Registers map[string]Hex `json:"registers,omitempty"`
	Frames    []Frame        `json:"frames,omitempty"`
	// InFlight is the index of the syscall the thread is blocked in, or -1.
	InFlight int `json:"in_flight"`
	// Blocked describes the syscall the thread was in when frozen, read
	// from its registers (so it is known even without a recorded history).
	Blocked *Blocked `json:"blocked,omitempty"`
}

// Blocked is a thread's in-progress syscall at the snapshot.
type Blocked struct {
	Syscall string `json:"syscall"`
	Futex   *Hex   `json:"futex,omitempty"` // the futex word it waits on
	// Owner is the thread holding the lock the futex belongs to, when the
	// lock records it (glibc mutexes and PI futexes do).
	Owner int `json:"owner,omitempty"`
}

// Frame is one stack frame, symbolized.
type Frame struct {
	PC     Hex    `json:"pc"`
	Module string `json:"module,omitempty"`
	Func   string `json:"func,omitempty"`
	Offset uint64 `json:"offset,omitempty"` // from the function's start
	File   string `json:"file,omitempty"`
	Line   int    `json:"line,omitempty"`
	Inline bool   `json:"inline,omitempty"` // inlined into the next frame
	How    string `json:"how"`              // regs, cfi, fp, badpc
	User   bool   `json:"user,omitempty"`   // in the program rather than a system library
}

// Event is one recorded event.
type Event struct {
	T        int64    `json:"t"` // ns relative to the trigger (negative: before)
	DurNs    uint64   `json:"dur_ns,omitempty"`
	TID      int      `json:"tid"`
	Kind     string   `json:"kind"`
	Name     string   `json:"name"`
	Nr       int      `json:"nr,omitempty"`
	Args     []string `json:"args,omitempty"`
	Raw      []Hex    `json:"raw,omitempty"`
	Ret      *int64   `json:"ret,omitempty"`
	Result   string   `json:"result,omitempty"`
	Errno    string   `json:"errno,omitempty"`
	Count    int      `json:"count,omitempty"`
	InFlight bool     `json:"in_flight,omitempty"`
	Text     string   `json:"text"`
}

// FD is an open file descriptor at the trigger.
type FD struct {
	Num    int    `json:"fd"`
	Target string `json:"target"`
}

// Mapping is a memory mapping at the trigger.
type Mapping struct {
	Start Hex    `json:"start"`
	End   Hex    `json:"end"`
	Perms string `json:"perms"`
	Path  string `json:"path,omitempty"`
}

// Output is a chunk the process wrote to stdout (1) or stderr (2).
type Output struct {
	FD    int    `json:"fd"`
	T     int64  `json:"t"`
	Text  string `json:"text"`
	Trunc bool   `json:"truncated,omitempty"`
}

// WriteJSON writes the report as indented JSON.
func (r *Report) WriteJSON(w io.Writer) error {
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(r)
}

// Read parses a report.
func Read(rd io.Reader) (*Report, error) {
	var r Report
	if err := json.NewDecoder(rd).Decode(&r); err != nil {
		return nil, err
	}
	if r.Schema != Schema {
		return nil, fmt.Errorf("report: unsupported schema %q (want %q)", r.Schema, Schema)
	}
	return &r, nil
}

// Headline is a one-line summary of the trigger.
func (r *Report) Headline() string {
	t := r.Trigger
	name := "process"
	if len(r.Process.Argv) > 0 {
		name = r.Process.Argv[0]
	}
	switch t.Kind {
	case "signal":
		s := fmt.Sprintf("%s (pid %d) died from %s", name, r.Process.Pid, t.Signal)
		if t.Code != "" {
			s += " (" + t.Code + ")"
		}
		return s
	case "exit":
		return fmt.Sprintf("%s (pid %d) exited with status %d", name, r.Process.Pid, *t.ExitCode)
	case "killed":
		return fmt.Sprintf("%s (pid %d) was killed by %s", name, r.Process.Pid, t.Signal)
	case "hang":
		if t.Code == "timeout" {
			return fmt.Sprintf("%s (pid %d) was still running at its timeout", name, r.Process.Pid)
		}
		return fmt.Sprintf("%s (pid %d): snapshot of the running process", name, r.Process.Pid)
	}
	return name
}
