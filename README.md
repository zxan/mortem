# faultline

A flight recorder for native Linux processes.

A core dump tells you the state a program died in. faultline also tells you
how it got there. It records what the program did, every syscall with
decoded arguments and payloads, signals, threads and execs, into small
per-thread rings. When the program crashes or fails, it freezes the whole
process, unwinds every thread, and explains the failure from that history.

```
$ faultline run ./closerace
faultline ▸ ./closerace (pid 69024) died from SIGSEGV (SEGV_MAPERR)
  2026-12-23 16:07:03.643  fault address 0x0  at `movzx eax, byte ptr [rax]`

── What happened ───────────────────────────────────────────────────────────────────────────────
  FAULT   NULL pointer dereference                                                      observed
          The program accessed memory at address 0. The faulting instruction is `movzx eax, byte
          ptr [rax]`, and rax = 0x0. The last frame in the program is main (closerace.c:40).
  CAUSE   fd 3 was closed by another thread while still in use                          inferred
          Thread 69025 closed fd 3 20.2ms before the end; thread 69026 then called read on it
          67.3µs before the end and got EBADF. The close happened on a different thread: a
          lifetime race between threads sharing the descriptor.

── Crashing thread 69024 (closerace) ───────────────────────────────────────────────────────────
  #0  main                                progs/closerace.c:40         closerace
  … 3 more frame(s)

── Last events (48 recorded over 41.39ms, ptrace) ──────────────────────────────────────────────
     ⋮  38 earlier event(s)
      -40.28ms  69024  +++ thread 69026 started +++
      -40.25ms  69026  set_robust_list(0x7f63e29fe9a0, 24) = 0
      -40.23ms  69026  clock_nanosleep(0, 0x0, {0.040000000s}, NULL) = 0 [40.14ms]
  ▶   -20.19ms  69025  close(3) = 0
      -20.13ms  69025  exit(0) = ?
      -20.12ms  69025  +++ thread exited with 0 +++
  ▶    -67.3µs  69026  read(3, 0x7f63e29fde00, 64) = -1 EBADF (bad file descriptor)
       -35.5µs  69026  exit(0) = ?
       -23.1µs  69026  +++ thread exited with 0 +++
  ▶          0  69024  --- SIGSEGV {si_code=SEGV_MAPERR, si_addr=0x0} ---

  report saved to ~/.local/state/faultline/20261223-160703-closerace-69024.json
```

The thread that closed the descriptor had already exited before the crash.
A core dump has no trace of it. The recorder kept its ring.

## What it diagnoses

Each finding is tagged **observed** (read from the process or the kernel) or
**inferred** (a heuristic conclusion you should check).

| Failure | What faultline reports |
|---|---|
| SIGSEGV | NULL dereference (with the field offset), wild pointer, non-canonical pointer (address recomputed from the decoded instruction, since the kernel reports 0 for these), stack overflow plus the recursing function, write to `.rodata`, jump through a NULL or corrupt function pointer (caller recovered), guard pages. Poison patterns (`0xdeadbeef`, allocator fills, ASCII bytes from an overflow) are recognized |
| Crash inside a library | the faulting register, and the program's call that passed the bad pointer |
| SIGABRT | assertion (expression, function, line), uncaught C++ exception (type and `what()`), glibc heap corruption (double free...), stack protector (which function's buffer), `_FORTIFY_SOURCE`, Rust panic |
| SIGFPE / SIGILL / SIGBUS | division by zero vs. `INT_MIN / -1` (divisor read from the register or memory), `ud2` traps, truncated mmapped files |
| SIGPIPE, SIGTERM, SIGKILL | the write that hit the closed pipe and what the fd was, who sent the signal (pid, comm, uid) |
| Nonzero exit | who called `exit()`, and the last stderr lines |
| **History** | `-1` from a failed `open` reused as a descriptor; descriptor closed by another thread; fault address inside an earlier `munmap`/`mprotect`; failed `execve` in a child; children killed by signals; failed calls ranked by relevance, with loader probing and `EAGAIN` noise filtered out; threads blocked in syscalls and for how long |

## How it works

```
faultline run ./prog
 │
 ├─ fork + PTRACE_TRACEME, exec ./prog, then convert to PTRACE_SEIZE
 │    (so every thread can later be frozen with PTRACE_INTERRUPT)
 ├─ inject a seccomp filter into the new image by hijacking its first
 │    syscall: prctl(NO_NEW_PRIVS) + seccomp(SET_MODE_FILTER, TSYNC)
 │    → only recorded syscalls stop; the kernel's seccomp action cache
 │      makes all others free
 ├─ per-thread rings: 96-byte records + payload arena, no allocation,
 │    consecutive identical calls folded into one record with a count
 │
 └─ fatal signal → signal-delivery-stop, before the kernel acts on it
      ├─ freeze all threads (PTRACE_INTERRUPT)
      ├─ read registers, maps, fds, the faulting instruction and its operand
      ├─ unwind every thread with DWARF CFI (.eh_frame/.debug_frame)
      ├─ deliver the signal: the process dies exactly as it would have,
      │    core dump and exit status included
      └─ symbolize (ELF, MiniDebugInfo, DWARF lines and inline frames,
           build-id debug files) → analyze → report
```

faultline needs no recompilation and no debug build. It works on stripped
and optimized binaries, from any language that runs natively (C, C++, Rust,
Zig). Frames get source lines wherever DWARF is available, including
separate debuginfo packages.

## Usage

```
faultline run [flags] [--] PROGRAM [ARGS...]
  -report crash|fail|always   when to report (default fail: crash or nonzero exit)
  -syscalls SPEC              default | all | none | 'default,+futex,-read'
  -ring N                     events kept per thread (default 1024)
  -capture N                  bytes kept per payload (default 256)
  -format text|json           text to stderr, or JSON to stdout
  -save DIR                   where reports go (default $XDG_STATE_HOME/faultline)

faultline show [REPORT.json]  re-render a saved report (default: the latest)
```

`faultline run` exits with the program's own status (128+signal if it was
killed), so it can be dropped into scripts and CI unchanged.

## Building

```
go build ./cmd/faultline
go test ./...          # end-to-end tests need gcc and g++; gdb for the unwinder oracle
```

Linux x86-64, Go 1.24+.

## Status

Working: the ptrace recorder, crash capture, unwinding, symbolization,
analysis, text and JSON reports.

The ptrace recorder costs two context switches per *recorded* syscall. That
is fine for debugging, but too much for hot paths. The eBPF recorder, which
keeps the rings in the kernel and needs no context switches, is next.
