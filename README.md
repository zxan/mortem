# faultline

**A flight recorder for native Linux processes.**

A core dump shows the state a program died in. faultline also shows how it
got there. It keeps a rolling record of what every thread did (each syscall
with decoded arguments and payloads, signals, thread and process
lifecycles), at about 0.3 µs per syscall, in rings that live in the kernel.
When a program crashes or fails, faultline freezes it, unwinds every thread,
and explains the failure from that history.

It works on unmodified binaries (C, C++, Rust, Zig, anything native),
stripped or optimized, with no recompilation and no debug build.

```
$ faultline run ./closerace
faultline ▸ ./closerace (pid 90951) died from SIGSEGV (SEGV_MAPERR)
  2026-12-23 16:51:54.698  fault address 0x0  at `movzx eax, byte ptr [rax]`

── What happened ─────────────────────────────────────────────────────────────────────
  FAULT   NULL pointer dereference                                            observed
          The program accessed memory at address 0. The faulting instruction is `movzx
          eax, byte ptr [rax]`, and rax = 0x0. The last frame in the program is main
          (closerace.c:40).
  CAUSE   fd 3 was closed by another thread while still in use                inferred
          Thread 90952 closed fd 3 20.2ms before the end; thread 90953 then called
          read on it 101.0µs before the end and got EBADF. The close happened on a
          different thread: a lifetime race between threads sharing the descriptor.

── Crashing thread 90951 (closerace) ─────────────────────────────────────────────────
  #0  main                                progs/closerace.c:40         closerace
  … 3 more frame(s)

── Last events (48 recorded over 41.56ms, ptrace) ────────────────────────────────────
     ⋮  39 earlier event(s)
      -40.23ms  90953  set_robust_list(0x7f98b2b1a9a0, 24) = 0
      -40.21ms  90953  clock_nanosleep(0, 0x0, {0.040000000s}, NULL) = 0 [40.08ms]
  ▶   -20.23ms  90952  close(3) = 0
      -20.19ms  90952  exit(0) = ?
      -20.18ms  90952  +++ thread exited with 0 +++
  ▶   -101.0µs  90953  read(3, 0x7f98b2b19e00, 64) = -1 EBADF (bad file descr…
       -64.0µs  90953  exit(0) = ?
       -50.4µs  90953  +++ thread exited with 0 +++
  ▶          0  90951  --- SIGSEGV {si_code=SEGV_MAPERR, si_addr=0x0} ---

  report saved to ~/.local/state/faultline/20261223-165154-closerace-90951.json
```

The thread that closed the descriptor exited 20 ms before the crash. A core
dump would show only `main` dereferencing NULL; faultline recorded the
close and the failed read that led to it.

## Three ways to use it

**Run a program under it.** `faultline run ./server --port 80` runs the
program and stays out of the way. If the program crashes or exits non-zero,
you get the report on stderr and a JSON copy on disk, and faultline exits
with the program's own status, so it drops into scripts and CI unchanged.

**Attach to a running process.** `faultline attach 4242` watches a live
process until it ends. Ctrl-C detaches cleanly.

**Ask a hung process what it is doing.** `faultline snapshot 4242` freezes
a running process for a moment, then lets it carry on. It reports where
every thread is, which syscall it is blocked in, and which lock it waits
for and who holds it. Deadlocks are detected from the locks themselves: a
glibc mutex records its owner, so the wait-for graph comes from memory,
with no history needed. `faultline run --timeout 30s ./test` does the
same for a program that outlives its deadline, then stops it as
`timeout(1)` would (exit 124), which is useful for hung CI jobs:

```
$ faultline run --timeout 1s ./deadlock
faultline ▸ ./deadlock (pid 104729) was still running at its timeout
  2026-12-23 17:07:06.118  at `ret`

── What happened ─────────────────────────────────────────────────────────────────────
  FAULT   Deadlock: 2 threads each wait for a lock another one holds          inferred
          thread 104730 (deadlock), in transfer (deadlock.c:15) waits for the lock at
          0x4030a0, held by thread 104731; thread 104731 (deadlock), in audit
          (deadlock.c:25) waits for the lock at 0x403060, held by thread 104730. The
          owners were read from the locks themselves (glibc mutexes record their
          owner's TID), so the cycle is real; a consistent lock order breaks it.
 CONTEXT  Thread 104729 (deadlock) is blocked in futex                        observed
```

**Watch the whole machine.** `sudo faultline watch` records every process
(or only one cgroup, e.g. a systemd service) and writes a report for each
one that crashes, with no ptrace and no cooperation from the crashing
program. A unit file is in [contrib/](contrib/faultline-watch.service).

```
$ sudo faultline watch          # output abbreviated
faultline: recording every process (256 events/thread, 1024 threads, 41 MiB); reports go to /var/lib/faultline
2026-12-23T16:40:29  /srv/app/worker (pid 223) died from SIGSEGV (SEGV_MAPERR): NULL pointer dereference  → /var/lib/faultline/20261223-164029-worker-223.json
2026-12-23T16:40:29  /srv/app/ingest (pid 228) died from SIGABRT (SI_TKILL): Heap corruption: free(): double free detected in tcache 2  → …
```

`faultline show` renders a saved report as text, JSON or a
self-contained HTML page (`--format html`) for sharing:

![HTML report](docs/html-report.png)

## What it diagnoses

Every finding is tagged **observed** (read from the process or the kernel)
or **inferred** (a heuristic; check it).

| Failure | What the report says |
|---|---|
| SIGSEGV | NULL dereference and the field offset; wild pointers; non-canonical pointers (the kernel reports address 0 for these, so faultline recomputes the address from the decoded instruction); stack overflow and the recursing function; writes to `.rodata`; jumps through NULL or corrupt function pointers (the caller is recovered); guard pages. It recognizes poison values (`0xdeadbeef`, allocator fill patterns) and ASCII bytes left by an overflow |
| Crash inside a library | the register holding the bad pointer, and the program's call that passed it in |
| SIGABRT | assertion (expression, function, line), uncaught C++ exception (type, `what()`, throw site), glibc heap corruption, stack-protector failures (naming the function whose buffer overflowed), `_FORTIFY_SOURCE`, Rust panics |
| SIGFPE, SIGILL, SIGBUS | division by zero vs `INT_MIN / -1` (the divisor read from the register or memory), `ud2` traps, truncated memory-mapped files |
| SIGPIPE, SIGTERM, SIGKILL | the write that hit the closed pipe and what the fd was; who sent the signal (pid, name, uid) |
| Non-zero exit | which function called `exit()`, and the last lines of stderr; Go panics (message and faulting function) |
| Hang (`snapshot`, `--timeout`) | deadlock cycles between threads, read from the locks' owner fields; which thread waits for which; threads that are running rather than waiting (spinners); what each blocked thread waits in |
| History | the `-1` from a failed `open` used as a descriptor; a descriptor closed by another thread; a fault address inside an earlier `munmap` or `mprotect`; failed `execve` in a child; children killed by signals; failed calls ranked by relevance, with dynamic-loader probing and `EAGAIN` noise filtered out; threads blocked in syscalls, and for how long |

## How it works

faultline has two recorders. Both write the same ring format and follow
the same capture and folding rules, so everything downstream is shared.

**The eBPF recorder** (root, or `CAP_BPF` + `CAP_PERFMON`) attaches
programs to the syscall, fork, exec, exit and signal tracepoints. Each
recorded thread's ring is a 96-byte-record array plus a payload arena,
kept in a kernel map. A recorded syscall costs about 0.3 µs, and
nothing crosses to userspace until a process is frozen and its rings are
read. Recorded tasks are marked in task-local storage, inherited at fork,
so unrecorded tasks pay one lookup. The rings live in a preallocated LRU
map, so they outlive the threads that wrote them.

**The ptrace recorder** needs no privileges. It injects a seccomp filter
into the program by hijacking its first syscall (`prctl(NO_NEW_PRIVS)`,
then `seccomp(SET_MODE_FILTER, TSYNC)`), so only recorded syscalls stop
the tracer. The kernel's seccomp action cache makes the rest free.

**Freezing.** Under `run` and `attach`, a fatal signal reaches faultline
at ptrace's signal-delivery-stop, before the kernel acts on it. Every
thread is then frozen with `PTRACE_INTERRUPT`: registers, memory map,
open files and memory are read intact. Then the signal is delivered, and
the process dies exactly as it would have, core dump and exit status
included. Under `watch` there is no ptrace, so the kernel captures the
crash itself: registers, the faulting instruction, the stack, the
executable mappings, and the binary's path. The capture runs in
`do_group_exit`, because the memory map cannot be walked at signal
delivery, where interrupts are off.

**Unwinding.** A DWARF CFI interpreter (`.eh_frame` and `.debug_frame`,
including DWARF expressions for PLT stubs and signal trampolines) walks
optimized code without frame pointers. It falls back to the frame-pointer
chain, and recovers the caller when execution jumped to a bad address.
The test suite checks it against gdb on `-O2` builds.

**Symbolization.** ELF symbol tables, Fedora's MiniDebugInfo, DWARF line
tables and inline chains, and separate debug files found by build-id,
debuglink or the local debuginfod cache. faultline never makes network
requests.

More detail, including what the BPF verifier required, is in
[docs/design.md](docs/design.md).

## Performance

Measured on a Ryzen 7 PRO 8840U (Zen 4, with the Safe-RET mitigation that
makes every kernel entry expensive), Linux 7.2, in a KVM guest; reproduce
with `scripts/bench.sh`.

Cost per syscall, `read(2)` of `/dev/null` in a loop:

| | ns/call | overhead |
|---|---:|---:|
| native | 378 | |
| faultline, eBPF recorder | 694 | +0.3 µs |
| faultline, ptrace recorder | 22,428 | +22 µs |
| faultline, ptrace, syscall not selected | 388 | +0.01 µs |
| `strace -f` | 20,647 | +20 µs |
| `gdb` with `catch syscall` | 141,187 | +141 µs |

The eBPF recorder adds about 70× less per syscall than ptrace-based
tracing (0.3 µs against 20 µs or more). Two costs it does have:

- **Startup.** Loading and verifying the BPF programs takes about 60 ms
  (85 ms for watch mode). For a program that runs 5 ms, that dominates:

  | workload, wall ms | native | eBPF | ptrace | strace |
  |---|---:|---:|---:|---:|
  | `tar -cf /dev/null /usr/include` | 29 | 106 | 151 | 169 |
  | `find /usr/include -name '*.h'` | 20 | 95 | 77 | 79 |
  | `gcc -O2 -c` (spawns cc1, as) | 40 | 113 | 91 | 96 |
  | `git log --oneline` | 5 | 92 | 13 | 17 |

- **System-wide tax.** While the eBPF recorder is loaded, syscall
  tracepoints are enabled for the whole system, and unrecorded processes
  pay about 0.13 µs per syscall on this machine (most of it the
  tracepoint path itself under this CPU's mitigations).

## Install

```
go install github.com/zxan/faultline/cmd/faultline@latest
faultline doctor        # what works on this machine, and why not
```

Linux on x86-64. The ptrace recorder works on any recent kernel. The eBPF
recorder needs kernel BTF (`/sys/kernel/btf/vmlinux`), and watch mode needs
the VMA iterator (Linux 6.7+). faultline is developed and tested in CI on
Linux 7.0 and 7.2.

## Usage

```
faultline run [flags] [--] PROGRAM [ARGS...]
faultline attach [flags] PID
  -backend auto|ebpf|ptrace   auto picks eBPF when privileged
  -report crash|fail|always   when to report (default fail: crash or non-zero exit)
  -syscalls SPEC              all | default | none | 'default,+futex,-read'
  -ring N                     events kept per thread (default 1024)
  -format text|json|html      text to stderr; json or html to stdout
  -save DIR                   where reports go (default $XDG_STATE_HOME/faultline)

faultline watch [flags]       record every process; report each crash (root)
  -cgroup DIR                 only processes in this cgroup2 directory
  -signals LIST               core (default: crash signals), or e.g. 'core,SIGKILL'
  -threads N, -ring N         ring count and size (default 1024 × 256 events, 41 MiB)

faultline snapshot PID        freeze a running process briefly; report every thread
faultline run --timeout D …   past the deadline: report what every thread is doing, kill
faultline show [REPORT.json]  re-render a saved report (default: the latest)
faultline doctor              check what works here
```

Reports are versioned JSON (`faultline.report/v1`, see
[internal/report/report.go](internal/report/report.go)).

## Limits

- x86-64 only, for now. The syscall table, unwinder and instruction
  decoder are per-architecture; arm64 is the natural next port.
- Payloads (paths, buffers) are captured up to 256 bytes. Consecutive
  identical calls are folded into one record with a count. Rings are
  per-thread, so a busy thread's history reaches back less far in time
  than an idle one's.
- With only ptrace available, `attach` catches crashes but records no
  history. A seccomp filter cannot be removed, and without a tracer it
  would make the selected syscalls fail, so faultline never injects one
  into a process it may detach from.
- If a crashing process is gone before faultline can read `/proc`, watch
  mode relies on what the kernel captured: 16 KiB of the crashing thread's
  stack, and no stacks of other threads.

## How it compares

- **strace** shows the same syscalls live, at about 20 µs each and with
  all output kept. faultline keeps only the recent past, at about 0.3 µs
  each, and explains the end.
- **rr** records everything for deterministic replay, at the cost of
  serializing threads and needing hardware counters. faultline replays
  nothing, but it can stay on, and it runs anywhere.
- **systemd-coredump / gdb** give you the final state. faultline adds the
  history before it, all-thread stacks without a core file, and a
  diagnosis.
- **JFR** (Java Flight Recorder) is the model: an always-on, bounded,
  low-overhead recorder whose data you only look at when something goes
  wrong. faultline brings that to native code.

## Development

```
go test ./...                 # unit tests; e2e tests need gcc, g++ (and gdb)
scripts/vmtest.sh             # the e2e suite on the eBPF recorder, as root in a
                              # VM booted from your own kernel (virtme-ng)
scripts/bench.sh              # the numbers above
go generate ./internal/bpfrec # rebuild the BPF object (clang)
```
