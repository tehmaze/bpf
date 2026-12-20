# Verifier agreement matrix

How often `ebpf/verifier` gives the verdict of the Linux verifier, on the cases of
`verdicts.tsv` that a kernel judged (it accepted or rejected the program).
"agree-kind" is the part of "agree" where both reject and the kinds match;
"agreement" is agree over judged. Regenerate it with:

    BPF_SELFTESTS_DIR=$PWD/build/selftests go test ./ebpf/verifier -run TestAgreement -update-agreement

## selftests

| kernel | judged | agree | agree-kind | we-accept-kernel-rejects | we-reject-kernel-accepts | not-judged | panic | timeout | agreement |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| 4.19.322 | 993 | 913 | 297 | 2 | 6 | 71 | 0 | 1 | 91.9% |
| 5.4.296 | 1632 | 1343 | 399 | 70 | 13 | 205 | 0 | 1 | 82.3% |
| 5.10.270 | 1606 | 1279 | 395 | 62 | 43 | 221 | 0 | 1 | 79.6% |
| 5.15.221 | 1684 | 1319 | 404 | 65 | 50 | 249 | 0 | 1 | 78.3% |
| 6.1.194 | 1686 | 1248 | 390 | 65 | 67 | 305 | 0 | 1 | 74.0% |
| 6.6.164 | 1701 | 1295 | 423 | 47 | 41 | 317 | 0 | 1 | 76.1% |
| 6.12.121 | 1719 | 1286 | 410 | 47 | 65 | 320 | 0 | 1 | 74.8% |
| 6.18.67 | 1719 | 1281 | 410 | 33 | 80 | 324 | 0 | 1 | 74.5% |
| 6.19.12 | 1747 | 1293 | 409 | 33 | 96 | 324 | 0 | 1 | 74.0% |
| 7.0.13 | 1746 | 1274 | 381 | 17 | 130 | 324 | 0 | 1 | 73.0% |
| 7.1.12 | 1746 | 1267 | 358 | 16 | 138 | 324 | 0 | 1 | 72.6% |
| 7.2.7 | 1747 | 1271 | 360 | 17 | 133 | 324 | 0 | 2 | 72.8% |
| 7.3.8 | 1747 | 1270 | 278 | 15 | 136 | 324 | 0 | 2 | 72.7% |
| **total** | 21473 | 16339 | 4914 | 489 | 998 | 3632 | 0 | 15 | 76.1% |

## verifier-clang

| kernel | judged | agree | agree-kind | we-accept-kernel-rejects | we-reject-kernel-accepts | not-judged | panic | timeout | agreement |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| 4.19.322 | 47 | 47 | 33 | 0 | 0 | 0 | 0 | 0 | 100.0% |
| 5.4.296 | 47 | 47 | 40 | 0 | 0 | 0 | 0 | 0 | 100.0% |
| 5.10.270 | 47 | 47 | 40 | 0 | 0 | 0 | 0 | 0 | 100.0% |
| 5.15.221 | 47 | 47 | 44 | 0 | 0 | 0 | 0 | 0 | 100.0% |
| 6.1.194 | 47 | 47 | 44 | 0 | 0 | 0 | 0 | 0 | 100.0% |
| 6.6.164 | 47 | 47 | 47 | 0 | 0 | 0 | 0 | 0 | 100.0% |
| 6.12.121 | 47 | 47 | 47 | 0 | 0 | 0 | 0 | 0 | 100.0% |
| 6.18.67 | 47 | 47 | 47 | 0 | 0 | 0 | 0 | 0 | 100.0% |
| 6.19.12 | 47 | 47 | 47 | 0 | 0 | 0 | 0 | 0 | 100.0% |
| 7.0.13 | 47 | 47 | 47 | 0 | 0 | 0 | 0 | 0 | 100.0% |
| 7.1.12 | 47 | 47 | 47 | 0 | 0 | 0 | 0 | 0 | 100.0% |
| 7.2.7 | 47 | 47 | 47 | 0 | 0 | 0 | 0 | 0 | 100.0% |
| 7.3.8 | 47 | 47 | 8 | 0 | 0 | 0 | 0 | 0 | 100.0% |
| **total** | 611 | 611 | 538 | 0 | 0 | 0 | 0 | 0 | 100.0% |
