/* kptr.c: kptr fields in map values.
 * Covers the four type tags that mark a kptr (kptr, kptr_ref, kptr_untrusted,
 * percpu_kptr), a tag behind a const qualifier, a plain pointer, a kptr in a
 * nested struct and a kptr in a global variable, in an array and a hash map.
 * Two programs stash a task found by its PID in a slot and take it out again
 * with bpf_kptr_xchg, which is how a program keeps a reference past its run. */
#include "bpf.h"

/* The kernel finds the real struct by name, but wants a complete one here. */
struct task_struct {
	int pid;
};

#define __kptr __attribute__((btf_type_tag("kptr")))
#define __kptr_ref __attribute__((btf_type_tag("kptr_ref")))
#define __kptr_untrusted __attribute__((btf_type_tag("kptr_untrusted")))
#define __percpu_kptr __attribute__((btf_type_tag("percpu_kptr")))

struct inner {
	__u64 pad;
	struct task_struct __kptr *task;
};

struct stash {
	__u64 id;
	struct task_struct __kptr *task;
	struct task_struct __kptr_untrusted *peek;
	struct task_struct *plain;
	const struct task_struct __kptr *konst;
	struct inner nested;
};

struct old_stash {
	struct task_struct __kptr_ref *task;
	struct task_struct __kptr *unref;
	struct task_struct __percpu_kptr *pcpu;
};

struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, 4);
	__type(key, __u32);
	__type(value, struct stash);
} stash_map SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 16);
	__type(key, __u32);
	__type(value, struct stash);
} stash_hash SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, struct old_stash);
} old_map SEC(".maps");

struct task_struct __kptr *global_task;

extern struct task_struct *bpf_task_from_pid(__s32 pid) __ksym;
extern void bpf_task_release(struct task_struct *p) __ksym;

static void *(*bpf_kptr_xchg)(void *map_value, void *ptr) = (void *)194;

/* Stash the task with PID 100 in slot 0 of stash_map and release whatever
 * the slot held. Returns 2 when it stashed, 1 when the task is unknown. */
SEC("xdp")
int stash_prog(void *ctx)
{
	struct task_struct *t;
	struct stash *s;
	__u32 key = 0;

	s = bpf_map_lookup_elem(&stash_map, &key);
	if (!s)
		return 0;
	t = bpf_task_from_pid(100);
	if (!t)
		return 1;
	t = bpf_kptr_xchg(&s->task, t);
	if (t)
		bpf_task_release(t);
	return 2;
}

/* Take the task out of slot 0 and release it. Returns 2 when the slot held
 * one, 1 when it was empty. */
SEC("xdp")
int unstash_prog(void *ctx)
{
	struct task_struct *t;
	struct stash *s;
	__u32 key = 0;

	s = bpf_map_lookup_elem(&stash_map, &key);
	if (!s)
		return 0;
	t = bpf_kptr_xchg(&s->task, 0);
	if (!t)
		return 1;
	bpf_task_release(t);
	return 2;
}

/* Acquire a reference and return without releasing it. */
SEC("xdp")
int leak_prog(void *ctx)
{
	struct task_struct *t = bpf_task_from_pid(100);

	return t != 0;
}

/* Stash the task of PID 100 in stash.peek of slot 0 of stash_map. */
SEC("xdp")
int stash_peek_prog(void *ctx)
{
	struct task_struct *t;
	struct stash *s;
	__u32 key = 0;

	s = bpf_map_lookup_elem(&stash_map, &key);
	if (!s)
		return 0;
	t = bpf_task_from_pid(100);
	if (!t)
		return 1;
	t = bpf_kptr_xchg(&s->peek, t);
	if (t)
		bpf_task_release(t);
	return 2;
}

/* Stash the task of PID 100 in stash.plain of slot 0 of stash_map. */
SEC("xdp")
int stash_plain_prog(void *ctx)
{
	struct task_struct *t;
	struct stash *s;
	__u32 key = 0;

	s = bpf_map_lookup_elem(&stash_map, &key);
	if (!s)
		return 0;
	t = bpf_task_from_pid(100);
	if (!t)
		return 1;
	t = bpf_kptr_xchg(&s->plain, t);
	if (t)
		bpf_task_release(t);
	return 2;
}

/* Stash the task of PID 100 in stash.nested.task of slot 0 of stash_map. */
SEC("xdp")
int stash_nested_prog(void *ctx)
{
	struct task_struct *t;
	struct stash *s;
	__u32 key = 0;

	s = bpf_map_lookup_elem(&stash_map, &key);
	if (!s)
		return 0;
	t = bpf_task_from_pid(100);
	if (!t)
		return 1;
	t = bpf_kptr_xchg(&s->nested.task, t);
	if (t)
		bpf_task_release(t);
	return 2;
}

/* Stash the task of PID 100 in stash.task of slot 0 of stash_hash. */
SEC("xdp")
int stash_hash_prog(void *ctx)
{
	struct task_struct *t;
	struct stash *s;
	__u32 key = 0;

	s = bpf_map_lookup_elem(&stash_hash, &key);
	if (!s)
		return 0;
	t = bpf_task_from_pid(100);
	if (!t)
		return 1;
	t = bpf_kptr_xchg(&s->task, t);
	if (t)
		bpf_task_release(t);
	return 2;
}

/* Stash the task of PID 100 in old_stash.task of slot 0 of old_map. */
SEC("xdp")
int old_ref_prog(void *ctx)
{
	struct task_struct *t;
	struct old_stash *s;
	__u32 key = 0;

	s = bpf_map_lookup_elem(&old_map, &key);
	if (!s)
		return 0;
	t = bpf_task_from_pid(100);
	if (!t)
		return 1;
	t = bpf_kptr_xchg(&s->task, t);
	if (t)
		bpf_task_release(t);
	return 2;
}

/* Stash the task of PID 100 in old_stash.unref of slot 0 of old_map. */
SEC("xdp")
int old_unref_prog(void *ctx)
{
	struct task_struct *t;
	struct old_stash *s;
	__u32 key = 0;

	s = bpf_map_lookup_elem(&old_map, &key);
	if (!s)
		return 0;
	t = bpf_task_from_pid(100);
	if (!t)
		return 1;
	t = bpf_kptr_xchg(&s->unref, t);
	if (t)
		bpf_task_release(t);
	return 2;
}

/* Stash the task of PID 100 in old_stash.pcpu of slot 0 of old_map. */
SEC("xdp")
int old_pcpu_prog(void *ctx)
{
	struct task_struct *t;
	struct old_stash *s;
	__u32 key = 0;

	s = bpf_map_lookup_elem(&old_map, &key);
	if (!s)
		return 0;
	t = bpf_task_from_pid(100);
	if (!t)
		return 1;
	t = bpf_kptr_xchg(&s->pcpu, t);
	if (t)
		bpf_task_release(t);
	return 2;
}
