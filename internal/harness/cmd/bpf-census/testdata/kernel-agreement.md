# The census against the kernel

Every program of the Cilium CI objects at CI load 0, judged by the census on the kernel its build targets
and loaded on that kernel. TestKernelVerdictsFromTables writes this file with kernel-verdicts.tsv.

| kernel | programs | both accept | only the kernel accepts | only the census accepts | both refuse | the kernel refuses, the census does not judge |
|---|---|---|---|---|---|---|
| 5.10 | 696 | 686 | 0 | 0 | 10 | 0 |
| 6.1 | 647 | 647 | 0 | 0 | 0 | 0 |
| 7.3 | 699 | 699 | 0 | 0 | 0 | 0 |

## Programs only the kernel accepts, by reason

| programs | 5.10 | 6.1 | 7.3 | census result | reason |
|---|---|---|---|---|---|
