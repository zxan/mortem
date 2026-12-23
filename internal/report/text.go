package report

import (
	"fmt"
	"io"
	"path/filepath"
	"sort"
	"strings"
	"unicode/utf8"
)

// TextOptions controls the terminal rendering.
type TextOptions struct {
	Color  bool
	Width  int // columns; 0 means 100
	Events int // events to show; 0 means 24
	Frames int // frames for the triggering thread; 0 means 24
}

type style struct{ on bool }

func (s style) c(code, txt string) string {
	if !s.on || txt == "" {
		return txt
	}
	return "\x1b[" + code + "m" + txt + "\x1b[0m"
}
func (s style) bold(t string) string { return s.c("1", t) }
func (s style) dim(t string) string  { return s.c("2", t) }
func (s style) red(t string) string  { return s.c("31", t) }
func (s style) yel(t string) string  { return s.c("33", t) }
func (s style) cyan(t string) string { return s.c("36", t) }
func (s style) grn(t string) string  { return s.c("32", t) }

// WriteText renders the report for a terminal.
func (r *Report) WriteText(w io.Writer, o TextOptions) error {
	if o.Width <= 0 {
		o.Width = 100
	}
	if o.Events <= 0 {
		o.Events = 24
	}
	if o.Frames <= 0 {
		o.Frames = 24
	}
	st := style{o.Color}
	var b strings.Builder
	p := func(format string, a ...any) { fmt.Fprintf(&b, format, a...) }
	rule := func(title string) {
		line := "── " + title + " "
		n := o.Width - utf8.RuneCountInString(line)
		if n < 3 {
			n = 3
		}
		p("\n%s\n", st.bold(line+strings.Repeat("─", n)))
	}

	head := r.Headline()
	if r.Trigger.Kind == "exit" && *r.Trigger.ExitCode == 0 {
		p("%s %s\n", st.grn("faultline ▸"), st.bold(head))
	} else {
		p("%s %s\n", st.red("faultline ▸"), st.bold(head))
	}
	meta := r.Trigger.Time.Format("2006-01-02 15:04:05.000")
	if r.Trigger.Addr != nil {
		meta += "  fault address " + r.Trigger.Addr.String()
	}
	if r.Trigger.Instruction != "" {
		meta += "  at `" + r.Trigger.Instruction + "`"
	}
	p("  %s\n", st.dim(meta))

	// What happened
	if len(r.Findings) > 0 {
		rule("What happened")
		for _, f := range r.Findings {
			tag := map[string]string{"fault": st.red(" FAULT "), "cause": st.yel(" CAUSE "), "context": st.cyan("CONTEXT")}[f.Kind]
			basis := st.dim(f.Basis)
			title := truncate(f.Title, o.Width-20)
			pad := o.Width - 10 - utf8.RuneCountInString(title) - len(f.Basis)
			if pad < 1 {
				pad = 1
			}
			p(" %s  %s%s%s\n", tag, st.bold(title), strings.Repeat(" ", pad), basis)
			if f.Detail != "" {
				for _, line := range wrap(f.Detail, o.Width-10) {
					p("          %s\n", line)
				}
			}
		}
	}

	// Triggering thread's stack
	var trig *Thread
	for i := range r.Threads {
		if r.Threads[i].Trigger {
			trig = &r.Threads[i]
		}
	}
	if trig != nil && len(trig.Frames) > 0 {
		verb := map[string]string{"signal": "Crashing thread", "exit": "Exiting thread"}[r.Trigger.Kind]
		rule(fmt.Sprintf("%s %d (%s)", verb, trig.TID, trig.Name))
		writeFrames(&b, st, trig.Frames, o.Frames)
	}

	// Event history
	if len(r.Events) > 0 {
		rule(fmt.Sprintf("Last events (%d recorded over %s, %s)", len(r.Events), durText(r.Recorder.WindowNs), r.Recorder.Backend))
		writeEvents(&b, st, r, o)
	} else if r.Recorder.Backend == "none" {
		rule("Events")
		p("  %s\n", st.dim("no history recorded (recorder disabled)"))
	}

	// Other threads
	var others []Thread
	for _, t := range r.Threads {
		if !t.Trigger {
			others = append(others, t)
		}
	}
	if len(others) > 0 {
		rule(fmt.Sprintf("Other threads (%d)", len(others)))
		for _, t := range others {
			state := t.State
			if t.InFlight >= 0 && t.InFlight < len(r.Events) {
				e := r.Events[t.InFlight]
				state = fmt.Sprintf("in %s for %s", truncate(e.Text, o.Width-40), durText(-e.T))
			}
			p("  %s %s  %s\n", st.bold(fmt.Sprint(t.TID)), st.dim("("+t.Name+")"), state)
			writeFrames(&b, st, t.Frames, 6)
		}
	}

	// Output tail
	if len(r.Output) > 0 {
		rule("Last output")
		var text strings.Builder
		for _, out := range r.Output {
			text.WriteString(out.Text)
		}
		lines := strings.Split(strings.TrimRight(text.String(), "\n"), "\n")
		if len(lines) > 8 {
			lines = lines[len(lines)-8:]
		}
		for _, l := range lines {
			p("  %s %s\n", st.dim("│"), truncate(l, o.Width-4))
		}
	}
	_, err := io.WriteString(w, b.String())
	return err
}

func writeFrames(b *strings.Builder, st style, frames []Frame, max int) {
	// Collapse the uninteresting tail: libc start-up and thread trampolines.
	end := len(frames)
	for end > 1 && isStartup(frames[end-1].Func) {
		end--
	}
	shown := frames[:end]
	if len(shown) > max {
		shown = shown[:max]
	}
	for i, f := range shown {
		name := f.Func
		if name == "" {
			name = "??"
		} else if f.Offset != 0 && f.File == "" {
			name += fmt.Sprintf("+%#x", f.Offset)
		}
		if f.Inline {
			name += " " + st.dim("[inlined]")
		}
		loc := ""
		if f.File != "" {
			loc = fmt.Sprintf("%s:%d", shortPath(f.File), f.Line)
		}
		mod := filepath.Base(f.Module)
		if f.Module == "" {
			mod = f.PC.String()
		}
		how := ""
		if f.How == "fp" || f.How == "badpc" {
			how = st.yel(" (" + f.How + ")")
		}
		idx := fmt.Sprintf("#%-2d", i)
		if f.User {
			fmt.Fprintf(b, "  %s %s  %s %s%s\n", st.dim(idx), st.bold(padRight(name, 34)), padRight(st.cyan(loc), 28), st.dim(mod), how)
		} else {
			fmt.Fprintf(b, "  %s %s  %s %s%s\n", st.dim(idx), padRight(name, 34), padRight(loc, 28), st.dim(mod), how)
		}
	}
	if hidden := len(frames) - len(shown); hidden > 0 {
		fmt.Fprintf(b, "  %s\n", st.dim(fmt.Sprintf("… %d more frame(s)", hidden)))
	}
}

func isStartup(fn string) bool {
	for _, s := range []string{"_start", "__libc_start", "start_thread", "clone", "__clone"} {
		if strings.Contains(fn, s) {
			return true
		}
	}
	return false
}

func writeEvents(b *strings.Builder, st style, r *Report, o TextOptions) {
	cited := map[int]bool{}
	for _, f := range r.Findings {
		if f.Kind == "fault" || f.Kind == "cause" {
			for _, i := range f.Events {
				cited[i] = true
			}
		}
	}
	show := map[int]bool{}
	for i := len(r.Events) - o.Events; i < len(r.Events); i++ {
		if i >= 0 {
			show[i] = true
		}
	}
	for i := range cited {
		show[i] = true
	}
	idx := make([]int, 0, len(show))
	for i := range show {
		idx = append(idx, i)
	}
	sort.Ints(idx)
	threads := map[int]bool{}
	for _, e := range r.Events {
		threads[e.TID] = true
	}
	prev := -1
	for _, i := range idx {
		if prev >= 0 && i != prev+1 || prev < 0 && i > 0 {
			gap := i - prev - 1
			fmt.Fprintf(b, "  %s\n", st.dim(fmt.Sprintf("   ⋮  %d earlier event(s)", gap)))
		}
		prev = i
		e := r.Events[i]
		mark := "  "
		text := e.Text
		switch {
		case cited[i]:
			mark = st.yel("▶ ")
		case e.Kind == "signal" && i == len(r.Events)-1:
			mark = st.red("✖ ")
		}
		tid := ""
		if len(threads) > 1 {
			tid = st.dim(fmt.Sprintf("%-7d", e.TID))
		}
		extra := ""
		if e.Count > 1 {
			extra += st.dim(fmt.Sprintf(" ×%d", e.Count))
		}
		if e.DurNs >= 1_000_000 {
			extra += st.dim(" [" + durText(int64(e.DurNs)) + "]")
		}
		width := o.Width - 24
		if len(threads) > 1 {
			width -= 7
		}
		text = truncate(text, width)
		switch {
		case e.Errno != "" && !strings.HasPrefix(e.Errno, "ERESTART"):
			text = st.red(text)
		case e.Kind != "syscall":
			text = st.cyan(text)
		case e.InFlight:
			text = st.yel(text)
		}
		fmt.Fprintf(b, "  %s%10s  %s%s%s\n", mark, st.dim(relTime(e.T)), tid, text, extra)
	}
}

func relTime(ns int64) string {
	if ns >= 0 {
		return "0"
	}
	return "-" + durText(-ns)
}

func durText(ns int64) string {
	switch {
	case ns < 1000:
		return fmt.Sprintf("%dns", ns)
	case ns < 1_000_000:
		return fmt.Sprintf("%.1fµs", float64(ns)/1e3)
	case ns < 1_000_000_000:
		return fmt.Sprintf("%.2fms", float64(ns)/1e6)
	}
	return fmt.Sprintf("%.2fs", float64(ns)/1e9)
}

func shortPath(p string) string {
	dir, base := filepath.Split(p)
	parent := filepath.Base(filepath.Clean(dir))
	if parent == "." || parent == "/" || dir == "" {
		return base
	}
	return parent + "/" + base
}

func truncate(s string, n int) string {
	if n < 8 {
		n = 8
	}
	if utf8.RuneCountInString(s) <= n {
		return s
	}
	r := []rune(s)
	return string(r[:n-1]) + "…"
}

// padRight pads by visible width, ignoring ANSI escapes.
func padRight(s string, n int) string {
	vis := utf8.RuneCountInString(stripANSI(s))
	if vis >= n {
		return s
	}
	return s + strings.Repeat(" ", n-vis)
}

func stripANSI(s string) string {
	var b strings.Builder
	esc := false
	for _, c := range s {
		switch {
		case c == '\x1b':
			esc = true
		case esc && c == 'm':
			esc = false
		case !esc:
			b.WriteRune(c)
		}
	}
	return b.String()
}

func wrap(s string, width int) []string {
	var lines []string
	var cur strings.Builder
	for _, word := range strings.Fields(s) {
		if cur.Len() > 0 && utf8.RuneCountInString(cur.String())+1+utf8.RuneCountInString(word) > width {
			lines = append(lines, cur.String())
			cur.Reset()
		}
		if cur.Len() > 0 {
			cur.WriteByte(' ')
		}
		cur.WriteString(word)
	}
	if cur.Len() > 0 {
		lines = append(lines, cur.String())
	}
	return lines
}
