# Verifier agreement matrix

How often `ebpf/verifier` gives the verdict of the Linux verifier, on the cases of
`verdicts.tsv` that a kernel judged (it accepted or rejected the program).
"agree-kind" is the part of "agree" where both reject and the kinds match;
"agreement" is agree over judged. Regenerate it with:

    BPF_SELFTESTS_DIR=$PWD/build/selftests go test ./ebpf/verifier -run TestAgreement -update-agreement

## selftests

| kernel | judged | agree | agree-kind | we-accept-kernel-rejects | we-reject-kernel-accepts | not-judged | panic | timeout | agreement |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| 4.19.322 | 993 | 793 | 267 | 0 | 1 | 199 | 0 | 0 | 79.9% |
| 5.4.296 | 1632 | 1166 | 402 | 10 | 5 | 451 | 0 | 0 | 71.4% |
| 5.10.270 | 1606 | 1142 | 391 | 0 | 24 | 440 | 0 | 0 | 71.1% |
| 5.15.221 | 1684 | 1152 | 387 | 0 | 24 | 508 | 0 | 0 | 68.4% |
| 6.1.194 | 1686 | 1132 | 375 | 0 | 14 | 540 | 0 | 0 | 67.1% |
| 6.6.164 | 1701 | 1136 | 397 | 0 | 4 | 561 | 0 | 0 | 66.8% |
| 6.12.121 | 1719 | 1143 | 390 | 1 | 9 | 566 | 0 | 0 | 66.5% |
| 6.18.67 | 1719 | 1141 | 383 | 0 | 10 | 568 | 0 | 0 | 66.4% |
| 6.19.12 | 1747 | 1130 | 378 | 1 | 19 | 597 | 0 | 0 | 64.7% |
| 7.0.13 | 1746 | 1135 | 331 | 1 | 14 | 596 | 0 | 0 | 65.0% |
| 7.1.12 | 1746 | 1131 | 321 | 3 | 16 | 596 | 0 | 0 | 64.8% |
| 7.2.7 | 1747 | 1133 | 324 | 3 | 15 | 596 | 0 | 0 | 64.9% |
| 7.3.8 | 1747 | 1136 | 325 | 1 | 14 | 596 | 0 | 0 | 65.0% |
| **total** | 21473 | 14470 | 4671 | 20 | 169 | 6814 | 0 | 0 | 67.4% |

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
