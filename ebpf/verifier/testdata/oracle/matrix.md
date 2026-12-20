# Verifier agreement matrix

How often `ebpf/verifier` gives the verdict of the Linux verifier, on the cases of
`verdicts.tsv` that a kernel judged (it accepted or rejected the program).
"agree-kind" is the part of "agree" where both reject and the kinds match;
"agreement" is agree over judged. Regenerate it with:

    BPF_SELFTESTS_DIR=$PWD/build/selftests go test ./ebpf/verifier -run TestAgreement -update-agreement

## selftests

| kernel | judged | agree | agree-kind | we-accept-kernel-rejects | we-reject-kernel-accepts | not-judged | panic | timeout | agreement |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| 4.19.322 | 993 | 782 | 264 | 0 | 1 | 210 | 0 | 0 | 78.8% |
| 5.4.296 | 1632 | 1150 | 398 | 10 | 5 | 467 | 0 | 0 | 70.5% |
| 5.10.270 | 1606 | 1123 | 383 | 0 | 24 | 459 | 0 | 0 | 69.9% |
| 5.15.221 | 1684 | 1134 | 379 | 0 | 24 | 526 | 0 | 0 | 67.3% |
| 6.1.194 | 1686 | 1118 | 367 | 0 | 14 | 554 | 0 | 0 | 66.3% |
| 6.6.164 | 1701 | 1122 | 389 | 0 | 4 | 575 | 0 | 0 | 66.0% |
| 6.12.121 | 1719 | 1129 | 382 | 1 | 9 | 580 | 0 | 0 | 65.7% |
| 6.18.67 | 1719 | 1127 | 376 | 0 | 11 | 581 | 0 | 0 | 65.6% |
| 6.19.12 | 1747 | 1116 | 371 | 1 | 20 | 610 | 0 | 0 | 63.9% |
| 7.0.13 | 1746 | 1121 | 324 | 1 | 15 | 609 | 0 | 0 | 64.2% |
| 7.1.12 | 1746 | 1117 | 316 | 3 | 17 | 609 | 0 | 0 | 64.0% |
| 7.2.7 | 1747 | 1119 | 319 | 3 | 16 | 609 | 0 | 0 | 64.1% |
| 7.3.8 | 1747 | 1122 | 320 | 1 | 15 | 609 | 0 | 0 | 64.2% |
| **total** | 21473 | 14280 | 4588 | 20 | 175 | 6998 | 0 | 0 | 66.5% |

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
| 7.3.8 | 47 | 47 | 47 | 0 | 0 | 0 | 0 | 0 | 100.0% |
| **total** | 611 | 611 | 577 | 0 | 0 | 0 | 0 | 0 | 100.0% |
