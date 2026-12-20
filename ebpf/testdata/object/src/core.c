/* core.c: CO-RE relocations against small kernel-shaped structs.
 * Covers field byte offset (plain member access), field byte size, field
 * exists, field signedness, bitfield shifts (LSHIFT_U64 and RSHIFT_U64, used
 * by a helper-based bitfield read), type exists, type size, type id local and
 * target, and enum value exists and value. Struct, field and enumerator names
 * follow the kernel (task_struct pid/tgid/real_parent/comm, sk_buff
 * len/protocol/pkt_type/ignore_df, enum bpf_map_type RINGBUF), so the
 * relocations resolve against a real vmlinux BTF. fixture_only_field and
 * FIXTURE_KIND_* are not in the kernel and resolve to "not found". */
#include "bpf.h"

struct PRESERVE_ACCESS_INDEX task_struct {
	int pid;
	int tgid;
	struct task_struct *real_parent;
	char comm[16];
	int fixture_only_field;
};

struct PRESERVE_ACCESS_INDEX sk_buff {
	unsigned int len;
	__u16 protocol;
	__u8 pkt_type : 3;
	__u8 ignore_df : 1;
};

enum fixture_kind {
	FIXTURE_KIND_ONE = 1,
	FIXTURE_KIND_TWO = 2,
};

/* Read a bitfield through its CO-RE offset, size and shifts. The helper reads
 * the containing bytes, then the shifts isolate the bits. */
#define core_read_bitfield(s, field) ({                                              \
	__u64 __v = 0;                                                               \
	__u32 __off = core_field_info((s)->field, BPF_FIELD_BYTE_OFFSET);            \
	__u32 __sz = core_field_info((s)->field, BPF_FIELD_BYTE_SIZE);               \
	__u32 __lsh = core_field_info((s)->field, BPF_FIELD_LSHIFT_U64);             \
	__u32 __rsh = core_field_info((s)->field, BPF_FIELD_RSHIFT_U64);             \
	bpf_probe_read_kernel(&__v, __sz, (const char *)(s) + __off);                \
	__v = (__v << __lsh) >> __rsh;                                               \
	__v;                                                                         \
})

SEC("kprobe/do_sys_openat2")
int core_task_fields(void *ctx)
{
	struct task_struct *t = (struct task_struct *)bpf_get_current_task();
	struct task_struct *parent;
	__u32 ppid = 0;
	__u32 comm_size;
	__u32 has_fixture;
	__u32 is_signed;

	if (!t)
		return 0;

	parent = t->real_parent;
	if (parent)
		ppid = parent->pid;

	comm_size = core_field_info(t->comm, BPF_FIELD_BYTE_SIZE);
	has_fixture = core_field_info(t->fixture_only_field, BPF_FIELD_EXISTS);
	is_signed = core_field_info(t->pid, BPF_FIELD_SIGNED);

	return t->pid + t->tgid + ppid + comm_size + has_fixture + is_signed;
}

SEC("kprobe/__kfree_skb")
int core_sk_buff(void *ctx)
{
	struct sk_buff *skb = *(struct sk_buff **)ctx;
	__u32 len_signed;
	__u32 proto_exists;
	__u64 pkt_type;
	__u64 ignore_df;

	if (!skb)
		return 0;

	len_signed = core_field_info(skb->len, BPF_FIELD_SIGNED);
	proto_exists = core_field_info(skb->protocol, BPF_FIELD_EXISTS);
	pkt_type = core_read_bitfield(skb, pkt_type);
	ignore_df = core_read_bitfield(skb, ignore_df);

	return skb->len + skb->protocol + len_signed + proto_exists + pkt_type + ignore_df;
}

SEC("tp_btf/sched_switch")
int core_types_and_enums(unsigned long long *ctx)
{
	struct task_struct *prev = (struct task_struct *)ctx[1];
	struct task_struct *next = (struct task_struct *)ctx[2];
	__u32 exists;
	__u32 size;
	__u32 id_local;
	__u32 id_target;
	__u32 sk_exists;
	__u32 ringbuf_value;
	__u32 ringbuf_exists;
	__u32 kind_one_exists;
	__u32 kind_two_value;

	exists = core_type_exists(struct task_struct);
	size = core_type_size(struct task_struct);
	id_local = core_type_id_local(struct task_struct);
	id_target = core_type_id_target(struct task_struct);
	sk_exists = core_type_exists(struct sk_buff);

	ringbuf_value = core_enum_value(enum bpf_map_type, BPF_MAP_TYPE_RINGBUF);
	ringbuf_exists = core_enum_exists(enum bpf_map_type, BPF_MAP_TYPE_RINGBUF);
	kind_one_exists = core_enum_exists(enum fixture_kind, FIXTURE_KIND_ONE);
	kind_two_value = core_enum_value(enum fixture_kind, FIXTURE_KIND_TWO);

	return prev->pid + next->pid + exists + size + id_local + id_target + sk_exists +
	       ringbuf_value + ringbuf_exists + kind_one_exists + kind_two_value;
}

/* The next two programs only return relocated constants: they read no kernel
 * memory, so the interpreter can run them and tests can compare the result
 * with what the target BTF says. */
SEC("socket")
__u64 core_offsets(void *ctx)
{
	struct task_struct *t = 0;
	__u64 off = core_field_info(t->tgid, BPF_FIELD_BYTE_OFFSET);
	__u64 size = core_type_size(struct task_struct);

	return (off << 32) | size;
}

SEC("socket")
__u64 core_flags(void *ctx)
{
	struct task_struct *t = 0;
	struct sk_buff *skb = 0;
	__u64 v = 0;

	v |= core_field_info(t->fixture_only_field, BPF_FIELD_EXISTS);
	v |= core_field_info(t->pid, BPF_FIELD_SIGNED) << 1;
	v |= core_field_info(skb->protocol, BPF_FIELD_EXISTS) << 2;
	v |= core_enum_exists(enum bpf_map_type, BPF_MAP_TYPE_HASH) << 3;
	v |= (__u64)core_field_info(skb->protocol, BPF_FIELD_BYTE_OFFSET) << 8;
	v |= (__u64)core_enum_value(enum bpf_map_type, BPF_MAP_TYPE_ARRAY) << 24;
	v |= (__u64)core_field_info(skb->len, BPF_FIELD_BYTE_SIZE) << 32;
	return v;
}
