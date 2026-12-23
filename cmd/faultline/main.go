package main

import (
	"fmt"
	"os"

	"github.com/zxan/faultline/internal/event"
	"github.com/zxan/faultline/internal/ptrace"
)

func main() {
	argv := os.Args[1:]
	cfg := ptrace.Config{Record: true, Policy: ptrace.OnFailure,
		Geometry: event.Geometry{Events: 1024, Arena: 65536, MaxCap: 256}}
	res, err := ptrace.Run(cfg, argv, &os.ProcAttr{Files: []*os.File{os.Stdin, os.Stdout, os.Stderr}})
	if err != nil {
		fmt.Fprintln(os.Stderr, "faultline:", err)
		os.Exit(1)
	}
	for _, s := range res.Snapshots {
		fmt.Printf("snapshot reason=%d pid=%d tid=%d threads=%d maps=%d fds=%d\n", s.Reason, s.Pid, s.TID, len(s.Threads), len(s.Maps), len(s.FDs))
		if s.Signal != nil {
			fmt.Printf("  signal %d code %d addr %#x\n", s.Signal.Signo, s.Signal.Code, s.Signal.Addr())
		}
		for _, e := range s.Events {
			fmt.Printf("  %12d %6d %s x%d\n", e.TS-s.Mono, e.TID, e.Call(), e.Count)
		}
		for _, t := range s.Threads {
			fmt.Printf("  thread %d %s %s rip=%#x ok=%v\n", t.TID, t.Comm, t.State, t.Regs.Rip, t.RegsOK)
		}
	}
	fmt.Println("status", res.Status)
}
