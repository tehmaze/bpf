# The tools census against the kernel

Every program of the objects that toolsobj/build.sh builds, judged by bpf-verify and loaded on the
same kernel series. TestToolsKernelVerdictsFromTables writes this file with tools-verdicts.tsv. A
program that the loader of the harness cannot prepare has no kernel verdict.

| census and kernel | 6.1 | 6.12 | 7.4 |
|---|---|---|---|
| verified, the kernel loads | 539 | 540 | 537 |
| verified, the kernel refuses (unsound) | 0 | 0 | 5 |
| verified, no kernel verdict | 0 | 0 | 0 |
| refused, the kernel loads | 8 | 5 | 4 |
| refused, the kernel refuses | 4 | 3 | 5 |
| refused, no kernel verdict | 11 | 0 | 0 |
| unverified, the kernel loads | 374 | 388 | 383 |
| unverified, the kernel refuses | 0 | 0 | 0 |
| unverified, no kernel verdict | 157 | 157 | 159 |
| programs | 1093 | 1093 | 1093 |
