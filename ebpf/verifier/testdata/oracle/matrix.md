# Verifier agreement matrix

How often `ebpf/verifier` gives the verdict of the Linux verifier, on the cases of
`verdicts.tsv` that a kernel judged (it accepted or rejected the program).
"agree-kind" is the part of "agree" where both reject and the kinds match;
"agreement" is agree over judged. Regenerate it with:

    BPF_SELFTESTS_DIR=$PWD/build/selftests go test -C internal/harness ./agreement -run TestAgreement -update-agreement

## selftests

| kernel | judged | agree | agree-kind | we-accept-kernel-rejects | we-reject-kernel-accepts | not-judged | panic | timeout | agreement |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| 4.19.322 | 996 | 992 | 362 | 0 | 1 | 3 | 0 | 0 | 99.6% |
| 5.4.296 | 1650 | 1629 | 590 | 0 | 6 | 15 | 0 | 0 | 98.7% |
| 5.10.270 | 1724 | 1660 | 594 | 0 | 32 | 32 | 0 | 0 | 96.3% |
| 5.15.221 | 1836 | 1742 | 614 | 0 | 32 | 62 | 0 | 0 | 94.9% |
| 6.1.194 | 1871 | 1717 | 643 | 0 | 19 | 135 | 0 | 0 | 91.8% |
| 6.6.164 | 1961 | 1823 | 683 | 0 | 6 | 132 | 0 | 0 | 93.0% |
| 6.12.121 | 2025 | 1830 | 692 | 0 | 10 | 185 | 0 | 0 | 90.4% |
| 6.18.67 | 2077 | 1861 | 691 | 0 | 9 | 207 | 0 | 0 | 89.6% |
| 6.19.12 | 2105 | 1869 | 691 | 0 | 25 | 211 | 0 | 0 | 88.8% |
| 7.0.13 | 2141 | 1885 | 656 | 0 | 19 | 237 | 0 | 0 | 88.0% |
| 7.1.12 | 2145 | 1885 | 597 | 1 | 22 | 237 | 0 | 0 | 87.9% |
| 7.2.7 | 2146 | 1894 | 599 | 1 | 15 | 236 | 0 | 0 | 88.3% |
| 7.3.8 | 2147 | 1895 | 594 | 0 | 16 | 236 | 0 | 0 | 88.3% |
| **total** | 24824 | 22682 | 8006 | 2 | 212 | 1928 | 0 | 0 | 91.4% |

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
