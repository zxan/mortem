// SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause)
/* faultline's in-kernel flight recorder.
 *
 * Every recorded thread owns a ring in BPF task-local storage: allocated on
 * first use, freed by the kernel with the task. Syscall and lifecycle
 * tracepoints append fixed 96-byte records plus payloads (paths, buffers,
 * socket addresses) to it. Nothing crosses to userspace until faultline
 * reads the rings of a frozen process, so the steady-state cost is the
 * tracepoint program itself: no context switches, no wakeups, no copies.
 *
 * The ring layout is internal/event/ring.go's wire format, and the capture
 * and folding rules mirror the ptrace recorder's exactly.
 */
#include "vmlinux.h"
#include "bpf_helpers.h"
#include "bpf_tracing.h"
#include "bpf_core_read.h"

char LICENSE[] SEC("license") = "Dual BSD/GPL";

#define HDR_SIZE 48
#define EV_SIZE 96
#define MAX_NR 512
#define MAX_IOV 16
#define MAX_ARGV 16
#define MAX_SOCK 128
#define RING_EXITED 1

enum { K_SYSCALL = 0, K_SIGNAL = 1, K_THREAD_START = 2, K_THREAD_EXIT = 3, K_EXEC = 4 };
enum { F_INFLIGHT = 1, F_TRUNC0 = 2, F_TRUNC1 = 4, F_FAULT0 = 8, F_FAULT1 = 16, F_RESTART = 32 };
#define NR_RESTART_SYSCALL 219
enum { CAP_NONE, CAP_STR, CAP_BUF, CAP_IOV, CAP_SOCK, CAP_ARGV, CAP_FIXED };
enum { CF_EXIT = 1, CF_LENPTR = 2 };
#define LEN_RET 0xff

struct fl_hdr {
	__u64 head;
	__u64 dpos;
	__u64 enter_dpos;
	__u32 tid;
	__u32 tgid;
	__u32 cur; /* 1 + slot of the in-flight syscall; 0 = none */
	__u32 flags;
	__u64 reserved;
};

struct fl_event {
	__u64 ts;
	__u64 ts_end;
	__s64 ret;
	__u64 args[6];
	__u32 tid;
	__u32 count;
	__u32 dpos;
	__u16 dlen[2];
	__u16 nr;
	__u16 kind;
	__u16 flags;
	__u16 aux;
};

struct capspec {
	__u8 kind;
	__u8 arg;
	__u8 len; /* argument holding the length, LEN_RET, or the size for CAP_FIXED */
	__u8 flags;
};

struct sysmeta {
	__u8 trace;
	__u8 fold;
	__u8 msg;
	__u8 pad;
	struct capspec cap[2];
};

/* The ring value. Its real size is set by the loader from the geometry. */
struct ring_blob {
	__u8 b[HDR_SIZE + EV_SIZE];
};

/* Geometry and policy, fixed at load time. The verifier sees these as
 * constants, which is what lets it bound every ring access. */
const volatile __u32 ev_mask = 0;
const volatile __u32 arena_mask = 0;
const volatile __u32 arena_off = 0;
const volatile bool watch_all = false;

/* Marks a task as recorded. Tiny, inherited at fork, freed with the task:
 * for every task on the system that is not recorded, the tracepoints cost
 * one task-storage lookup. */
struct {
	__uint(type, BPF_MAP_TYPE_TASK_STORAGE);
	__uint(map_flags, BPF_F_NO_PREALLOC);
	__type(key, int);
	__type(value, __u32);
} tracked SEC(".maps");

/* The rings, keyed by tgid << 32 | tid. Preallocated (an LRU hash cannot
 * fail to allocate at run time) and evicted least-recently-used first, so
 * rings of exited threads survive until something needs the room. Entry
 * count and value size are set by the loader. */
struct {
	__uint(type, BPF_MAP_TYPE_LRU_HASH);
	__uint(max_entries, 1);
	__type(key, __u64);
	__type(value, struct ring_blob);
} rings SEC(".maps");

/* An all-zero ring to initialise new ones from. */
struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, struct ring_blob);
} blank SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, MAX_NR);
	__type(key, __u32);
	__type(value, struct sysmeta);
} meta SEC(".maps");

struct sender_key {
	__u32 tgid;
	__u32 sig;
};

struct sender {
	__u32 pid;
	__u32 uid;
	char comm[16];
};

/* Who sent which signal to a recorded process, for the delivery record. */
struct {
	__uint(type, BPF_MAP_TYPE_LRU_HASH);
	__uint(max_entries, 4096);
	__type(key, struct sender_key);
	__type(value, struct sender);
} senders SEC(".maps");

static __always_inline struct fl_event *slot(void *r, __u64 idx)
{
	__u64 s = idx & ev_mask;
	return r + HDR_SIZE + s * EV_SIZE;
}

static __always_inline void *arena(void *r, __u64 pos)
{
	return r + arena_off + (pos & arena_mask);
}

static __always_inline bool is_err(__s64 v)
{
	return v < 0 && v >= -4095;
}

static __always_inline bool recorded(struct task_struct *t)
{
	return watch_all || bpf_task_storage_get(&tracked, t, 0, 0);
}

/* ring_get returns a task's ring, creating it if asked. reset starts it
 * afresh even if one exists (a new task reusing a dead task's ids). */
static __always_inline struct fl_hdr *ring_get(struct task_struct *t, bool create, bool reset)
{
	__u64 key = (__u64)t->tgid << 32 | (__u32)t->pid;
	struct fl_hdr *h = reset ? 0 : bpf_map_lookup_elem(&rings, &key);
	if (!h && create) {
		__u32 z = 0;
		void *zero = bpf_map_lookup_elem(&blank, &z);
		if (!zero)
			return 0;
		bpf_map_update_elem(&rings, &key, zero, reset ? BPF_ANY : BPF_NOEXIST);
		h = bpf_map_lookup_elem(&rings, &key);
	}
	if (h && !h->tid) {
		h->tid = t->pid;
		h->tgid = t->tgid;
	}
	return h;
}

static __always_inline struct fl_hdr *ring_of(struct task_struct *t, bool create)
{
	if (!recorded(t))
		return 0;
	return ring_get(t, create, false);
}

static __always_inline __u64 argn(struct fl_event *e, __u32 i)
{
	if (i > 5)
		return 0;
	return e->args[i];
}

/* Payload limit. Fixed at compile time so the looping captures below can be
 * global functions: the verifier checks those once, on their own, instead of
 * once per call path (inlined, they exceed its 1M-instruction budget). */
#define CAP 256

/* A capture destination: a payload starting anywhere in the first CAP bytes
 * of the window may run CAP bytes further. */
struct capwin {
	__u8 b[2 * CAP];
};

/* cap_iov gathers the data of an iovec array and returns the byte count.
 *
 * The verifier unrolls bounded loops, so the body keeps exactly one value
 * it must track precisely (copied); every iteration then reaches the loop
 * head in an equivalent state and the copies are pruned. Truncation and the
 * readv return-value limit are applied by the caller. */
__noinline int cap_iov(struct capwin *dst, __u64 ptr, __u64 count)
{
	__u32 copied = 0;

	if (!dst)
		return 0;
	for (int k = 0; k < MAX_IOV; k++) {
		struct {
			__u64 base;
			__u64 len;
		} iov;
		if (k >= count)
			break;
		if (bpf_probe_read_user(&iov, sizeof(iov), (void *)(ptr + k * 16)))
			break;
		__u32 room = CAP - copied;
		__u64 len = iov.len < room ? iov.len : room;
		if (bpf_probe_read_user(&dst->b[copied], len, (void *)iov.base))
			break;
		copied += len;
		if (copied >= CAP)
			break;
	}
	return copied;
}

/* cap_argv gathers a NULL-terminated string array, NUL-separated. */
__noinline int cap_argv(struct capwin *dst, __u64 ptr)
{
	__u32 copied = 0;

	if (!dst)
		return 0;
	for (int k = 0; k < MAX_ARGV; k++) {
		__u64 sp = 0;
		if (bpf_probe_read_user(&sp, sizeof(sp), (void *)(ptr + k * 8)))
			break;
		if (!sp)
			break;
		__u32 room = CAP - copied;
		long n = bpf_probe_read_user_str(&dst->b[copied], room, (void *)sp);
		if (n <= 0)
			break;
		copied += n; /* keeps the NUL as the separator */
		if (copied >= CAP)
			break;
	}
	return copied;
}

#define R_TRUNC (1 << 16)
#define R_FAULT (1 << 17)

/* cap_one copies one payload of the given kind to dst. len is the length
 * argument (or the return value, or the iovec count); spec packs the capture
 * kind, flags and fixed size (BPF calls take five arguments). Returns the byte count
 * or'd with R_TRUNC / R_FAULT. A global function: verified once, on its own. */
__noinline int cap_one(struct capwin *dst, __u32 spec, __u64 ptr, __u64 len, __s64 ret)
{
	__u32 kind = spec & 0xff, flags = (spec >> 8) & 0xff, fixed = spec >> 16;
	long n;
	int st = 0;

	if (!dst)
		return 0;
	switch (kind) {
	case CAP_STR:
		n = bpf_probe_read_user_str(dst, CAP, (void *)ptr);
		if (n <= 0)
			return R_FAULT;
		return ((n - 1) & (CAP - 1)) | (n >= CAP ? R_TRUNC : 0); /* drop the NUL */
	case CAP_FIXED:
		if (fixed > 16)
			fixed = 16;
		if (!fixed)
			return 0;
		if (bpf_probe_read_user(dst, fixed, (void *)ptr))
			return R_FAULT;
		return fixed;
	case CAP_BUF:
	case CAP_SOCK:
		if (kind == CAP_SOCK && (flags & CF_LENPTR)) {
			__u32 l = 0;
			if (bpf_probe_read_user(&l, sizeof(l), (void *)len))
				return R_FAULT;
			len = l;
		}
		if ((__s64)len <= 0)
			return 0;
		if (kind == CAP_SOCK && len > MAX_SOCK)
			len = MAX_SOCK;
		if (len > CAP) {
			len = CAP;
			st = R_TRUNC;
		}
		if (bpf_probe_read_user(dst, len, (void *)ptr))
			return R_FAULT;
		return len | st;
	case CAP_IOV:
		n = cap_iov(dst, ptr, len);
		if ((flags & CF_EXIT) && n > ret)
			n = ret; /* readv filled only ret bytes */
		if (n < 0)
			n = 0;
		if (n >= CAP || len > MAX_IOV)
			st = R_TRUNC;
		return (n & (2 * CAP - 1)) | st;
	case CAP_ARGV:
		n = cap_argv(dst, ptr);
		if (n < 0)
			n = 0;
		return (n & (2 * CAP - 1)) | (n >= CAP ? R_TRUNC : 0);
	}
	return 0;
}

/* capture stores the payloads of the current phase (entry or exit). Both
 * payloads of a call are stored contiguously from e->dpos. */
static __always_inline void capture(struct fl_hdr *h, struct fl_event *e, struct sysmeta *m,
				    __u8 phase, __s64 ret)
{
	__u32 total = 0;
	bool started = false;

	for (int i = 0; i < 2; i++) {
		struct capspec *c = &m->cap[i];
		if (c->kind == CAP_NONE || (c->flags & CF_EXIT) != phase)
			continue;
		if (phase && is_err(ret))
			continue;
		__u64 ptr = argn(e, c->arg);
		if (!ptr)
			continue;
		if (!started) {
			e->dpos = h->dpos;
			started = true;
		}
		if (total > CAP)
			total = CAP;
		void *dst = arena(h, e->dpos) + total;
		__u64 len = c->len == LEN_RET ? (__u64)ret : argn(e, c->len);
		int res = cap_one(dst, c->kind | c->flags << 8 | (__u32)c->len << 16, ptr, len, ret);
		if (res & R_TRUNC)
			e->flags |= i ? F_TRUNC1 : F_TRUNC0;
		if (res & R_FAULT)
			e->flags |= i ? F_FAULT1 : F_FAULT0;
		__u32 n = res & 0xffff;
		if (n > CAP)
			n = CAP;
		e->dlen[i & 1] = n;
		total += n;
	}
	h->dpos += total;
}

/* push appends a non-syscall event, with an optional kernel string payload. */
static __always_inline void push(struct fl_hdr *h, __u16 kind, __u64 a0, __u64 a1, __u64 a2,
				 __u64 a3, __u64 a4, const void *kstr)
{
	struct fl_event *e = slot(h, h->head);
	__u64 now = bpf_ktime_get_ns();

	e->ts = now;
	e->ts_end = now;
	e->ret = 0;
	e->args[0] = a0;
	e->args[1] = a1;
	e->args[2] = a2;
	e->args[3] = a3;
	e->args[4] = a4;
	e->args[5] = 0;
	e->tid = h->tid;
	e->count = 1;
	e->dpos = h->dpos;
	e->dlen[0] = 0;
	e->dlen[1] = 0;
	e->nr = 0;
	e->kind = kind;
	e->flags = 0;
	e->aux = 0;
	if (kstr) {
		void *dst = arena(h, h->dpos);
		long n = bpf_probe_read_kernel_str(dst, CAP, kstr);
		if (n > 0) {
			n -= 1;
			if (n > CAP)
				n = CAP;
			e->dlen[0] = n;
			h->dpos += n;
		}
	}
	h->head++;
}

SEC("tp_btf/sys_enter")
int BPF_PROG(fl_sys_enter, struct pt_regs *regs, long id)
{
	struct task_struct *t = bpf_get_current_task_btf();
	if (id < 0 || id >= MAX_NR || !recorded(t))
		return 0;
	__u32 nr = id;
	struct sysmeta *m = bpf_map_lookup_elem(&meta, &nr);
	if (!m || !m->trace)
		return 0;
	struct fl_hdr *h = ring_get(t, true, false);
	if (!h)
		return 0;
	__u64 now = bpf_ktime_get_ns();

	/* An interrupted syscall being restarted continues its record, so a
	 * blocked call keeps its original start time. */
	if (h->cur) {
		struct fl_event *p = slot(h, h->cur - 1);
		if (p->flags & F_RESTART) {
			if (p->nr == nr || nr == NR_RESTART_SYSCALL) {
				p->flags &= ~F_RESTART;
				return 0;
			}
			p->flags &= ~(F_RESTART | F_INFLIGHT); /* a handler ran instead */
			p->ts_end = now;
		}
	}

	struct fl_event *e = slot(h, h->head);
	e->ts = now;
	e->ts_end = 0;
	e->ret = 0;
	e->args[0] = regs->di;
	e->args[1] = regs->si;
	e->args[2] = regs->dx;
	e->args[3] = regs->r10;
	e->args[4] = regs->r8;
	e->args[5] = regs->r9;
	e->tid = h->tid;
	e->count = 1;
	e->dpos = h->dpos;
	e->dlen[0] = 0;
	e->dlen[1] = 0;
	e->nr = nr;
	e->kind = K_SYSCALL;
	e->flags = F_INFLIGHT;
	e->aux = 0;
	h->cur = (h->head & ev_mask) + 1;
	h->enter_dpos = h->dpos;
	h->head++;
	capture(h, e, m, 0, 0);
	return 0;
}

SEC("tp_btf/sys_exit")
int BPF_PROG(fl_sys_exit, struct pt_regs *regs, long ret)
{
	struct task_struct *t = bpf_get_current_task_btf();
	struct fl_hdr *h = ring_of(t, false);
	if (!h || !h->cur)
		return 0;
	__u32 cur = (h->cur - 1) & ev_mask;
	struct fl_event *e = slot(h, cur);
	if (ret <= -512 && ret >= -516) {
		/* ERESTART*: interrupted, and the kernel will restart it. */
		e->ret = ret;
		e->flags |= F_RESTART;
		return 0;
	}
	h->cur = 0;
	__u32 nr = e->nr;
	struct sysmeta *m = bpf_map_lookup_elem(&meta, &nr);
	if (!m)
		return 0;
	capture(h, e, m, CF_EXIT, ret);
	e->ts_end = bpf_ktime_get_ns();
	e->ret = ret;
	e->flags &= ~F_INFLIGHT;

	/* Fold into the previous record: same rule as sys.CanFold. Only if
	 * nothing was recorded after this call's entry. */
	if (!m->fold || h->head < 2 || cur != ((h->head - 1) & ev_mask))
		return 0;
	struct fl_event *p = slot(h, h->head - 2);
	if (p->kind != K_SYSCALL || (p->flags & F_INFLIGHT) || p->nr != e->nr ||
	    p->count == 0xffffffff || p->args[0] != e->args[0])
		return 0;
	__s32 fd = e->args[0];
	if (m->msg && fd >= 0 && fd <= 2)
		return 0;
	if ((is_err(p->ret) || is_err(ret)) && p->ret != ret)
		return 0;
	p->count++;
	p->ts_end = e->ts_end;
	p->ret = ret;
	h->head--;
	h->dpos = h->enter_dpos;
	return 0;
}

SEC("tp_btf/sched_process_fork")
int BPF_PROG(fl_fork, struct task_struct *parent, struct task_struct *child)
{
	if (!recorded(parent))
		return 0;
	/* Children of recorded tasks are recorded, with a fresh ring even if a
	 * dead task with the same ids left one behind. */
	if (!watch_all)
		bpf_task_storage_get(&tracked, child, 0, BPF_LOCAL_STORAGE_GET_F_CREATE);
	ring_get(child, true, true);
	struct fl_hdr *h = ring_get(parent, true, false);
	if (h)
		push(h, K_THREAD_START, child->pid, 0, child->pid == child->tgid, 0, 0, 0);
	return 0;
}

SEC("tp_btf/sched_process_exec")
int BPF_PROG(fl_exec, struct task_struct *p, int old_pid, struct linux_binprm *bprm)
{
	/* A non-leader that execs takes over the leader's pid, and so its ring. */
	struct fl_hdr *h = ring_of(p, true);
	if (!h)
		return 0;
	push(h, K_EXEC, 0, 0, 0, 0, 0, BPF_CORE_READ(bprm, filename));
	return 0;
}

SEC("tp_btf/sched_process_exit")
int BPF_PROG(fl_task_exit, struct task_struct *p)
{
	struct fl_hdr *h = ring_of(p, false);
	if (!h)
		return 0;
	int code = p->exit_code;
	__s64 status = (code & 0x7f) ? -(__s64)(code & 0x7f) : (code >> 8) & 0xff;
	push(h, K_THREAD_EXIT, status, code, 0, 0, 0, 0);
	h->flags |= RING_EXITED;
	return 0;
}

SEC("tp_btf/signal_generate")
int BPF_PROG(fl_signal_generate, int sig, struct kernel_siginfo *info, struct task_struct *task)
{
	if (!recorded(task))
		return 0;
	struct sender s = {};
	s.pid = bpf_get_current_pid_tgid() >> 32;
	s.uid = bpf_get_current_uid_gid();
	bpf_get_current_comm(s.comm, sizeof(s.comm));
	struct sender_key k = { task->tgid, sig };
	bpf_map_update_elem(&senders, &k, &s, BPF_ANY);
	return 0;
}

SEC("tp_btf/signal_deliver")
int BPF_PROG(fl_signal_deliver, int sig, struct kernel_siginfo *info)
{
	struct task_struct *t = bpf_get_current_task_btf();
	struct fl_hdr *h = ring_of(t, false);
	if (!h)
		return 0;
	/* siginfo's leading fields are ABI: signo, errno, code, then the union. */
	struct {
		__s32 signo, err, code, pad;
		__u64 u0;
	} si = {};
	bpf_probe_read_kernel(&si, sizeof(si), info);
	__u64 pid = (__u32)si.u0, uid = si.u0 >> 32;
	const void *comm = 0;
	struct sender_key k = { t->tgid, sig };
	struct sender *s = 0;
	if (si.code <= 0)
		s = bpf_map_lookup_elem(&senders, &k);
	if (s)
		comm = s->comm;
	push(h, K_SIGNAL, sig, (__u32)si.code, pid, uid, si.u0, comm);
	if (s)
		bpf_map_delete_elem(&senders, &k);
	return 0;
}
