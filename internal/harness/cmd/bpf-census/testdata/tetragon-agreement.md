# The Tetragon census against the kernel

Every program of the pinned Tetragon objects, judged by the census on the kernels where the agent
picks it and loaded on that kernel. TestTetragonKernelVerdictsFromTables writes this file with
tetragon-verdicts.tsv. A program whose loader our side cannot build (an extern kfunc or ksym) has no
kernel verdict and is counted as blocked, not as a disagreement.

| kernel | the census verifies | the kernel loads (confirmed) | the kernel refuses (unsound) | the kernel loads, the census does not verify | both refuse | no kernel verdict (loader blocked) |
|---|---|---|---|---|---|---|
| 5.4 | 55 | 55 | 0 | 10 | 8 | 1 |
| 6.1 | 103 | 103 | 0 | 0 | 4 | 0 |
| 7.3 | 134 | 134 | 0 | 0 | 4 | 0 |
| 7.4 | 134 | 134 | 0 | 0 | 4 | 0 |
