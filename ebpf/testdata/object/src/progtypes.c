/* progtypes.c: one minimal program per section name, plus an unknown section.
 * Covers the section-name to program-type table: socket, xdp (and xdp.frags),
 * tc and classifier, kprobe/kretprobe, ksyscall, tracepoints (tp, tp_btf,
 * raw_tracepoint), fentry/fexit, lsm and lsm.s, cgroup, sk_skb, sk_msg,
 * sockops, perf_event, uprobe, iter, syscall, and an unknown section. Each
 * program returns a different constant so the tests can tell them apart. */
#include "bpf.h"

SEC("socket") int socket_prog(void *ctx) { return 1; }
SEC("xdp") int xdp_prog(void *ctx) { return 2; }
SEC("xdp.frags") int xdp_frags_prog(void *ctx) { return 3; }
SEC("tc") int tc_prog(void *ctx) { return 4; }
SEC("classifier") int classifier_prog(void *ctx) { return 5; }
SEC("kprobe/do_sys_openat2") int kprobe_prog(void *ctx) { return 6; }
SEC("kretprobe/do_sys_openat2") int kretprobe_prog(void *ctx) { return 7; }
SEC("ksyscall/execve") int ksyscall_prog(void *ctx) { return 8; }
SEC("tracepoint/syscalls/sys_enter_openat") int tracepoint_prog(void *ctx) { return 9; }
SEC("tp/sched/sched_switch") int tp_prog(void *ctx) { return 10; }
SEC("raw_tracepoint/sys_enter") int raw_tracepoint_prog(void *ctx) { return 11; }
SEC("tp_btf/sched_switch") int tp_btf_prog(void *ctx) { return 12; }
SEC("fentry/do_unlinkat") int fentry_prog(void *ctx) { return 13; }
SEC("fexit/do_unlinkat") int fexit_prog(void *ctx) { return 14; }
SEC("lsm/file_open") int lsm_prog(void *ctx) { return 15; }
SEC("lsm.s/bprm_check_security") int lsm_sleepable_prog(void *ctx) { return 16; }
SEC("cgroup_skb/ingress") int cgroup_skb_prog(void *ctx) { return 17; }
SEC("cgroup/connect4") int cgroup_sock_addr_prog(void *ctx) { return 18; }
SEC("sk_skb/stream_verdict") int sk_skb_prog(void *ctx) { return 19; }
SEC("sk_msg") int sk_msg_prog(void *ctx) { return 20; }
SEC("sockops") int sockops_prog(void *ctx) { return 21; }
SEC("perf_event") int perf_event_prog(void *ctx) { return 22; }
SEC("uprobe//bin/sh:main") int uprobe_prog(void *ctx) { return 23; }
SEC("iter/task") int iter_task_prog(void *ctx) { return 24; }
SEC("syscall") int syscall_prog(void *ctx) { return 25; }
SEC("mystery/thing") int unknown_section_prog(void *ctx) { return 26; }
