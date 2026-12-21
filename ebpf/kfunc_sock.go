package ebpf

import "github.com/tehmaze/bpf/ebpf/ctx"

func init() {
	kfuncRegistrars = append(kfuncRegistrars, func(s *KfuncSet) {
		s.Register("bpf_sock_destroy", kfuncSockDestroy)
	})
	addKfuncProtos(
		KfuncProto{Name: "bpf_sock_destroy", Args: [5]ArgKind{ArgPtrToBTFID}, Flags: KfuncTrustedArgs},
	)
}

// kfuncSockDestroy implements bpf_sock_destroy(sk), Linux 6.5, which the
// kernel allows in iter/tcp and iter/udp programs only (the interpreter does
// not check the program type). sk is a struct sock_common pointer, the
// sk_common or udp_sk member of the iterator context, and names the
// [ctx.Socket] of Env.Sockets with that Addr.
//
// The kfunc aborts the socket: the owner gets ECONNABORTED from its next
// operation and a TCP peer gets a reset. Here that is [ctx.Socket.Destroy],
// which the host reads back with [ctx.Socket.Destroyed]. It returns 0. For a
// socket of a protocol other than TCP and UDP the protocol has no
// diag_destroy and the result is -EOPNOTSUPP, with the socket untouched. A
// pointer that is no socket of Env.Sockets gives -EINVAL; the kernel's
// verifier only lets a trusted socket pointer reach the kfunc, so this
// result stands for a model that lacks the socket.
//
// Unverified: the result for a socket that is already closed or aborted,
// which this model reports as 0 again.
func kfuncSockDestroy(c *Call) (uint64, error) {
	if c.R1 == 0 {
		return negErrno(eINVAL), nil
	}
	var sk *ctx.Socket
	for _, s := range c.Env().Sockets {
		if s != nil && s.Addr == c.R1 {
			sk = s
			break
		}
	}
	if sk == nil {
		return negErrno(eINVAL), nil
	}
	if sk.Protocol != ctx.ProtoTCP && sk.Protocol != ctx.ProtoUDP {
		return negErrno(eNOTSUP), nil
	}
	sk.Destroy()
	return 0, nil
}
