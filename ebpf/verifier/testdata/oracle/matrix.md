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
| 5.10.270 | 1606 | 1125 | 383 | 0 | 24 | 457 | 0 | 0 | 70.0% |
| 5.15.221 | 1684 | 1136 | 379 | 0 | 24 | 524 | 0 | 0 | 67.5% |
| 6.1.194 | 1686 | 1120 | 367 | 0 | 14 | 552 | 0 | 0 | 66.4% |
| 6.6.164 | 1701 | 1124 | 389 | 0 | 4 | 573 | 0 | 0 | 66.1% |
| 6.12.121 | 1719 | 1131 | 382 | 1 | 9 | 578 | 0 | 0 | 65.8% |
| 6.18.67 | 1719 | 1129 | 376 | 0 | 10 | 580 | 0 | 0 | 65.7% |
| 6.19.12 | 1747 | 1118 | 371 | 1 | 19 | 609 | 0 | 0 | 64.0% |
| 7.0.13 | 1746 | 1123 | 324 | 1 | 14 | 608 | 0 | 0 | 64.3% |
| 7.1.12 | 1746 | 1119 | 316 | 3 | 16 | 608 | 0 | 0 | 64.1% |
| 7.2.7 | 1747 | 1121 | 319 | 3 | 15 | 608 | 0 | 0 | 64.2% |
| 7.3.8 | 1747 | 1124 | 320 | 1 | 14 | 608 | 0 | 0 | 64.3% |
| **total** | 21473 | 14302 | 4588 | 20 | 169 | 6982 | 0 | 0 | 66.6% |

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
