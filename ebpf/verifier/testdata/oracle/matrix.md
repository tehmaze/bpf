# Verifier agreement matrix

How often `ebpf/verifier` gives the verdict of the Linux verifier, on the cases of
`verdicts.tsv` that a kernel judged (it accepted or rejected the program).
"agree-kind" is the part of "agree" where both reject and the kinds match;
"agreement" is agree over judged. Regenerate it with:

    BPF_SELFTESTS_DIR=$PWD/build/selftests go test ./ebpf/verifier -run TestAgreement -update-agreement

## selftests

| kernel | judged | agree | agree-kind | we-accept-kernel-rejects | we-reject-kernel-accepts | not-judged | panic | timeout | agreement |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| 4.19.322 | 993 | 874 | 275 | 23 | 15 | 80 | 0 | 1 | 88.0% |
| 5.4.296 | 1632 | 1278 | 362 | 101 | 23 | 229 | 0 | 1 | 78.3% |
| 5.10.270 | 1606 | 1224 | 363 | 88 | 50 | 243 | 0 | 1 | 76.2% |
| 5.15.221 | 1684 | 1261 | 372 | 94 | 57 | 271 | 0 | 1 | 74.9% |
| 6.1.194 | 1686 | 1192 | 359 | 94 | 72 | 327 | 0 | 1 | 70.7% |
| 6.6.164 | 1701 | 1229 | 385 | 81 | 51 | 339 | 0 | 1 | 72.3% |
| 6.12.121 | 1719 | 1215 | 367 | 86 | 75 | 342 | 0 | 1 | 70.7% |
| 6.18.67 | 1719 | 1203 | 363 | 79 | 90 | 346 | 0 | 1 | 70.0% |
| 6.19.12 | 1747 | 1216 | 362 | 78 | 106 | 346 | 0 | 1 | 69.6% |
| 7.0.13 | 1746 | 1199 | 334 | 60 | 140 | 346 | 0 | 1 | 68.7% |
| 7.1.12 | 1746 | 1192 | 311 | 59 | 148 | 346 | 0 | 1 | 68.3% |
| 7.2.7 | 1747 | 1196 | 314 | 61 | 143 | 346 | 0 | 1 | 68.5% |
| 7.3.8 | 1747 | 1198 | 235 | 59 | 143 | 346 | 0 | 1 | 68.6% |
| **total** | 21473 | 15477 | 4402 | 963 | 1113 | 3907 | 0 | 13 | 72.1% |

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
