# Design notes

This document explains decisions that are not obvious from the code, and
what the kernel required.

## One event model, two recorders

Both recorders write the same per-thread ring:

```
struct fl_ring_hdr {           // 48 bytes
    u64 head;                  // events ever written; slot = head & (events-1)
    u64 dpos;                  // payload bytes ever written
    u64 enter_dpos;            // dpos when the in-flight syscall entered
    u32 tid, tgid;
    u32 cur;                   // 1 + slot of the in-flight syscall; 0 = none
    u32 flags;
    u64 reserved;
};
struct fl_event {              // 96 bytes
    u64 ts, ts_end; s64 ret; u64 args[6];
    u32 tid, count, dpos; u16 dlen[2];
    u16 nr, kind, flags, aux;
};
// then events[N] (N a power of two), then a payload arena of A bytes
// followed by 4*256 bytes of slack
```

`cur` is offset by one because BPF storage starts zero-filled. A payload
written near the end of the arena runs into the slack instead of wrapping.
That keeps the BPF writer branch-free. The reader detects payloads that
newer ones overwrote by comparing absolute positions.

The capture rules (which argument is a path, which a buffer whose length
is the return value, which an iovec array) and the folding rule (merge
consecutive calls with the same syscall, same first argument and same
outcome class) come from one table in `internal/sys`. The ptrace recorder
reads it directly; the BPF recorder gets it through an array map filled at
load time. Writes to fds 0 to 2 never fold, so the last message on stderr
survives.

A syscall interrupted by a signal returns `ERESTARTSYS` (or one of its
siblings) to the kernel, which restarts it. Both recorders keep such a
record in flight and continue it on re-entry, so a thread frozen while
blocked in `read()` still shows as blocked, timed from its first entry.
Freezing a thread with ptrace itself causes such an interruption.

## The ptrace recorder

`PTRACE_TRACEME` is the only way Go can start a traced child, but
`PTRACE_INTERRUPT` (needed to freeze all threads) works only on tracees
attached with `PTRACE_SEIZE`. faultline therefore detaches the child at
its post-exec stop with `SIGSTOP` pending and seizes it again. The pending
`SIGSTOP` stops the child before it runs a single instruction.

The seccomp filter has to be installed by the tracee itself. faultline
waits for the new image's first syscall-entry stop, swaps in
`prctl(PR_SET_NO_NEW_PRIVS)`, lets it complete, rewinds `rip` by the
2-byte `syscall` instruction, and repeats with
`seccomp(SET_MODE_FILTER, TSYNC, &prog)`. The filter program is staged
below the red zone of the stack. It only reads `arch` and `nr`, which lets
the kernel's seccomp action cache skip it entirely for unselected calls
(+10 ns measured, against +22 µs for a selected one).

## The eBPF recorder, and the verifier

**Where rings live.** Task-local storage was the first choice: per-task,
O(1), freed with the task. But on current kernels its elements are
allocated without sleeping, which in practice limits them to a few KiB,
and a ring is 128 KiB. Rings therefore live in a preallocated LRU hash
keyed by `tgid << 32 | tid`. That has three consequences, all useful:
allocation cannot fail on the hot path; rings outlive their threads, so
dead threads keep their history and watch mode can read a crashed
process's rings after it is gone; and the least recently active threads
are evicted first. Task-local storage is still used for the tiny "is this
task recorded" mark, which is inherited at fork.

**Verifier budget.** The verifier simulates every path. Three things kept
it within its 1M-instruction limit, and later cut load time:

- The payload gathers (iovecs, argv) are *global* functions. A global
  function is verified once on its own, while a static function is
  re-verified at every call site, for every caller state.
- A bounded loop is explored iteration by iteration, and a path is pruned
  only when its state is a subset of one already explored. The running
  byte count in the iovec gather carried a slightly different value range
  on every path, so nothing was pruned and the cost grew superlinearly
  (14.6K instructions). Masking it after each addition
  (`copied = (copied + len) & 511`) changes no value but erases that
  history, so paths merge: 1.8K instructions.
- In watch mode's capture program, the VMA loop index had to stay
  precise, so each iteration was verified separately (89K instructions,
  over the limit on Linux 7.0). Moving the per-mapping work into a global
  function brought it to 8.6K.

`FAULTLINE_VERIFIER_STATS=1` prints each program's verification cost.

**Reading user memory.** BPF programs on these tracepoints cannot take
page faults. A forked child's string literals are not mapped until first
touched, because fork no longer copies page tables for file-backed
mappings. So reading `execve`'s path at entry can fail. The syscall
itself reads that memory, so the recorder retries failed entry captures
at exit. CI on Linux 7.0 caught this; the development kernel happened to
have the page mapped.

## Watch mode: capturing a crash in the kernel

`signal_deliver` runs with the signal lock held and interrupts off.
There, the VMA iterator refuses to take the mmap lock (`-EBUSY`). So
`signal_deliver` only records a fatal signal in a small map, and the
capture runs in `fentry/do_group_exit`, which every fatal signal reaches
next. At that point the memory map and the user registers are still
intact (`exit_mm` comes later in `do_exit`).

It captures the registers, 16 bytes at `rip`, up to 16 KiB of stack (up
to the end of the stack's mapping), every executable mapping (start, end,
offset, inode and name), and the executable's path. `bpf_d_path` is not
available there, so the path comes from walking `d_parent`. That yields a
path relative to the file's mount, which userspace resolves by trying the
system's mount points and checking the inode. Mapping names are resolved
the same way.

If `/proc/<pid>` still has a memory map when the record arrives (with
systemd-coredump, crashed processes linger while their core is written),
faultline uses it. A zombie's `/proc` files read successfully but empty,
so "alive" means "has a memory map".

## Analysis

The analyzer works only from the report, so saved reports can be
re-analyzed and watch-mode reports get the same treatment as live ones.
It classifies the fault from `si_code`, the memory map and the decoded
faulting instruction (x86asm). The memory operand's address is
recomputed from the registers, which is the only way to get an address
for general-protection faults, where the kernel reports 0. It then links
the fault to the history: the `-1` returned by a failed `open` showing
up as a descriptor, a descriptor closed by another thread, a fault
address inside an earlier `munmap`. Remaining failed calls are ranked by
kind, errno, recency and thread, and known-benign probes (loader path
search, `isatty`, non-blocking I/O) are dropped.

Findings carry their basis. "Observed" means read from the process or
the kernel. "Inferred" means a heuristic, phrased as one.
