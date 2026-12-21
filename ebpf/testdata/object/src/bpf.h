/* Minimal BPF declarations for the object fixtures in ../. Written for
 * github.com/tehmaze/bpf. Helper numbers and map/enum values are the uapi
 * values (include/uapi/linux/bpf.h); the CO-RE builtin kinds are the values
 * accepted by clang's __builtin_preserve_* builtins. No kernel or libbpf
 * header is copied here. */
#ifndef OBJECT_FIXTURE_BPF_H
#define OBJECT_FIXTURE_BPF_H

typedef unsigned char __u8;
typedef unsigned short __u16;
typedef unsigned int __u32;
typedef unsigned long long __u64;
typedef signed char __s8;
typedef short __s16;
typedef int __s32;
typedef long long __s64;

#define SEC(name) __attribute__((section(name), used))
#define __uint(name, val) int(*name)[val]
#define __type(name, val) __typeof__(val) * name
#define __array(name, val) __typeof__(val) * name[]
#define __noinline __attribute__((noinline))
#define __weak __attribute__((weak))
/* Declares a symbol that the kernel provides: a kfunc or a kernel variable. */
#define __ksym __attribute__((section(".ksyms")))
#define __always_inline inline __attribute__((always_inline))

enum bpf_map_type {
	BPF_MAP_TYPE_UNSPEC = 0,
	BPF_MAP_TYPE_HASH = 1,
	BPF_MAP_TYPE_ARRAY = 2,
	BPF_MAP_TYPE_PROG_ARRAY = 3,
	BPF_MAP_TYPE_PERCPU_HASH = 5,
	BPF_MAP_TYPE_PERCPU_ARRAY = 6,
	BPF_MAP_TYPE_LRU_HASH = 9,
	BPF_MAP_TYPE_ARRAY_OF_MAPS = 12,
	BPF_MAP_TYPE_RINGBUF = 27,
};

enum {
	BPF_ANY = 0,
	BPF_NOEXIST = 1,
	BPF_EXIST = 2,
};

/* Helper prototypes. The numbers are the BPF_FUNC_* ids. */
static void *(*bpf_map_lookup_elem)(void *map, const void *key) = (void *)1;
static long (*bpf_map_update_elem)(void *map, const void *key, const void *value, __u64 flags) = (void *)2;
static long (*bpf_map_delete_elem)(void *map, const void *key) = (void *)3;
static __u64 (*bpf_ktime_get_ns)(void) = (void *)5;
static __u32 (*bpf_get_prandom_u32)(void) = (void *)7;
static __u32 (*bpf_get_smp_processor_id)(void) = (void *)8;
static long (*bpf_tail_call)(void *ctx, void *prog_array_map, __u32 index) = (void *)12;
static __u64 (*bpf_get_current_pid_tgid)(void) = (void *)14;
static long (*bpf_get_current_comm)(void *buf, __u32 size_of_buf) = (void *)16;
static void *(*bpf_get_current_task)(void) = (void *)35;
static long (*bpf_probe_read_kernel)(void *dst, __u32 size, const void *unsafe_ptr) = (void *)113;
static void *(*bpf_ringbuf_reserve)(void *ringbuf, __u64 size, __u64 flags) = (void *)131;
static void (*bpf_ringbuf_submit)(void *data, __u64 flags) = (void *)132;
static long (*bpf_loop)(__u32 nr_loops, long (*callback_fn)(__u32 index, void *ctx), void *callback_ctx, __u64 flags) = (void *)181;

/* CO-RE: marks a struct so that member accesses get field relocations. */
#define PRESERVE_ACCESS_INDEX __attribute__((preserve_access_index))

/* Kinds for __builtin_preserve_field_info. */
#define BPF_FIELD_BYTE_OFFSET 0
#define BPF_FIELD_BYTE_SIZE 1
#define BPF_FIELD_EXISTS 2
#define BPF_FIELD_SIGNED 3
#define BPF_FIELD_LSHIFT_U64 4
#define BPF_FIELD_RSHIFT_U64 5

#define core_field_info(e, kind) __builtin_preserve_field_info((e), (kind))

/* Type and enum builtins take their own small flag sets (clang's BPF backend
 * rejects anything else). Type ids come from __builtin_btf_type_id. */
#define core_type_exists(t) __builtin_preserve_type_info(*(__typeof__(t) *)0, 0)
#define core_type_size(t) __builtin_preserve_type_info(*(__typeof__(t) *)0, 1)
#define core_type_id_local(t) __builtin_btf_type_id(*(__typeof__(t) *)0, 0)
#define core_type_id_target(t) __builtin_btf_type_id(*(__typeof__(t) *)0, 1)

/* The enumerator must not be parenthesised: clang only accepts a bare name. */
#define core_enum_exists(t, v) __builtin_preserve_enum_value(*(__typeof__(t) *)v, 0)
#define core_enum_value(t, v) __builtin_preserve_enum_value(*(__typeof__(t) *)v, 1)

#endif /* OBJECT_FIXTURE_BPF_H */
