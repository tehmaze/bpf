# The census against the kernel

Every program of the Cilium CI objects at CI load 0, judged by the census on the kernel its build targets
and loaded on that kernel. TestKernelAgreement writes this file from kernel-verdicts.tsv.

| kernel | programs | both accept | only the kernel accepts | only the census accepts | both refuse |
|---|---|---|---|---|---|
| 5.10 | 696 | 336 | 350 | 0 | 10 |
| 6.1 | 647 | 284 | 363 | 0 | 0 |
| 7.3 | 699 | 281 | 418 | 0 | 0 |

## Programs only the kernel accepts, by reason

| programs | 5.10 | 6.1 | 7.3 | census result | reason |
|---|---|---|---|---|---|
| 548 | 232 | 163 | 153 | unverified | helper fib_lookup#N has no prototype (insn N) |
| 305 | 88 | 72 | 145 | refused by the verifier | insn N: BPF program is too large. Processed N insn |
| 178 | 0 | 88 | 90 | unverified | helper xdp_get_buff_len#N has no prototype (insn N) |
| 31 | 12 | 12 | 7 | unverified | helper skb_set_tunnel_opt#N has no prototype (insn N) |
| 30 | 10 | 10 | 10 | unverified | helper redirect_peer#N has no prototype (insn N) |
| 17 | 0 | 8 | 9 | unverified | argument N of global function snat_v6_nat() points to "__s8" (insn N) |
| 14 | 8 | 6 | 0 | refused by the verifier | insn N: invalid access to packet, off=N size=N, Rn(id=N,off=N,r=N) |
| 8 | 0 | 4 | 4 | unverified | helper xdp_load_bytes#N has no prototype (insn N) |
