# Verifier agreement matrix

How often `ebpf/verifier` gives the verdict of the Linux verifier, on the cases of
`verdicts.tsv` that a kernel judged (it accepted or rejected the program).
"agree-kind" is the part of "agree" where both reject and the kinds match;
"agreement" is agree over judged. Regenerate it with:

    BPF_SELFTESTS_DIR=$PWD/build/selftests go test ./ebpf/verifier -run TestAgreement -update-agreement

## selftests

| kernel | judged | agree | agree-kind | we-accept-kernel-rejects | we-reject-kernel-accepts | not-judged | panic | timeout | agreement |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| 4.19.322 | 993 | 747 | 252 | 0 | 1 | 245 | 0 | 0 | 75.2% |
| 5.4.296 | 1632 | 1101 | 381 | 10 | 5 | 516 | 0 | 0 | 67.5% |
| 5.10.270 | 1606 | 1073 | 361 | 0 | 24 | 509 | 0 | 0 | 66.8% |
| 5.15.221 | 1684 | 1085 | 361 | 0 | 24 | 575 | 0 | 0 | 64.4% |
| 6.1.194 | 1686 | 1076 | 349 | 0 | 14 | 596 | 0 | 0 | 63.8% |
| 6.6.164 | 1701 | 1080 | 371 | 0 | 4 | 617 | 0 | 0 | 63.5% |
| 6.12.121 | 1719 | 1075 | 359 | 1 | 9 | 634 | 0 | 0 | 62.5% |
| 6.18.67 | 1719 | 1073 | 353 | 0 | 11 | 635 | 0 | 0 | 62.4% |
| 6.19.12 | 1747 | 1062 | 348 | 1 | 20 | 664 | 0 | 0 | 60.8% |
| 7.0.13 | 1746 | 1067 | 301 | 1 | 15 | 663 | 0 | 0 | 61.1% |
| 7.1.12 | 1746 | 1063 | 295 | 3 | 17 | 663 | 0 | 0 | 60.9% |
| 7.2.7 | 1747 | 1065 | 298 | 3 | 16 | 663 | 0 | 0 | 61.0% |
| 7.3.8 | 1747 | 1068 | 299 | 1 | 15 | 663 | 0 | 0 | 61.1% |
| **total** | 21473 | 13635 | 4328 | 20 | 175 | 7643 | 0 | 0 | 63.5% |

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
