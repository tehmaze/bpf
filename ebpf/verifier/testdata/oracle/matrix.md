# Verifier agreement matrix

How often `ebpf/verifier` gives the verdict of the Linux verifier, on the cases of
`verdicts.tsv` that a kernel judged (it accepted or rejected the program).
"agree-kind" is the part of "agree" where both reject and the kinds match;
"agreement" is agree over judged. Regenerate it with:

    BPF_SELFTESTS_DIR=$PWD/build/selftests go test -C internal/harness ./agreement -run TestAgreement -update-agreement

## selftests

| kernel | judged | agree | agree-kind | we-accept-kernel-rejects | we-reject-kernel-accepts | not-judged | panic | timeout | agreement |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| 4.19.322 | 996 | 987 | 358 | 0 | 1 | 8 | 0 | 0 | 99.1% |
| 5.4.296 | 1650 | 1617 | 580 | 0 | 6 | 27 | 0 | 0 | 98.0% |
| 5.10.270 | 1724 | 1648 | 585 | 0 | 32 | 44 | 0 | 0 | 95.6% |
| 5.15.221 | 1836 | 1693 | 587 | 0 | 32 | 111 | 0 | 0 | 92.2% |
| 6.1.194 | 1871 | 1642 | 600 | 0 | 19 | 210 | 0 | 0 | 87.8% |
| 6.6.164 | 1961 | 1689 | 632 | 0 | 7 | 265 | 0 | 0 | 86.1% |
| 6.12.121 | 2025 | 1696 | 639 | 0 | 11 | 318 | 0 | 0 | 83.8% |
| 6.18.67 | 2077 | 1699 | 627 | 0 | 10 | 368 | 0 | 0 | 81.8% |
| 6.19.12 | 2105 | 1679 | 616 | 0 | 26 | 400 | 0 | 0 | 79.8% |
| 7.0.13 | 2142 | 1687 | 572 | 0 | 20 | 435 | 0 | 0 | 78.8% |
| 7.1.12 | 2146 | 1687 | 542 | 1 | 23 | 435 | 0 | 0 | 78.6% |
| 7.2.7 | 2147 | 1696 | 544 | 1 | 16 | 434 | 0 | 0 | 79.0% |
| 7.3.8 | 2148 | 1696 | 541 | 0 | 17 | 435 | 0 | 0 | 79.0% |
| **total** | 24828 | 21116 | 7423 | 2 | 220 | 3490 | 0 | 0 | 85.0% |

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
