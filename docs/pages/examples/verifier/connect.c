#include <linux/bpf.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>

/* The one field of struct sock that the program reads. CO-RE finds it in the
 * BTF of the kernel. */
struct sock_common {
	__u16 skc_family;
} __attribute__((preserve_access_index));

struct sock {
	struct sock_common __sk_common;
} __attribute__((preserve_access_index));

__u64 ipv6_connects;

SEC("fentry/tcp_connect")
int BPF_PROG(on_connect, struct sock *sk)
{
	if (sk->__sk_common.skc_family == 10) /* AF_INET6 */
		__sync_fetch_and_add(&ipv6_connects, 1);

	return 0;
}

char LICENSE[] SEC("license") = "GPL";
