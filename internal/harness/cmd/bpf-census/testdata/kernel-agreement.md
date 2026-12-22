# The census against the kernel

Every program of the Cilium CI objects at CI load 0, judged by the census on the kernel its build targets
and loaded on that kernel. TestKernelVerdictsFromTables writes this file with kernel-verdicts.tsv.

| kernel | programs | both accept | only the kernel accepts | only the census accepts | both refuse | the kernel refuses, the census does not judge |
|---|---|---|---|---|---|---|
| 5.10 | 696 | 499 | 187 | 0 | 0 | 10 |
| 6.1 | 647 | 453 | 194 | 0 | 0 | 0 |
| 7.3 | 699 | 388 | 311 | 0 | 0 | 0 |

## Programs only the kernel accepts, by reason

| programs | 5.10 | 6.1 | 7.3 | census result | reason |
|---|---|---|---|---|---|
| 661 | 179 | 180 | 302 | refused by the verifier | insn N: BPF program is too large. Processed N insn |
| 17 | 0 | 8 | 9 | unverified | argument N of global function snat_v6_nat() points to "__s8" (insn N) |
| 14 | 8 | 6 | 0 | refused by the verifier | insn N: invalid access to packet, off=N size=N, Rn(id=N,off=N,r=N) |
