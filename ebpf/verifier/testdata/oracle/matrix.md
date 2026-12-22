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
| 5.10.270 | 1724 | 1661 | 594 | 0 | 32 | 31 | 0 | 0 | 96.3% |
| 5.15.221 | 1836 | 1743 | 614 | 0 | 32 | 61 | 0 | 0 | 94.9% |
| 6.1.194 | 1871 | 1718 | 643 | 0 | 19 | 134 | 0 | 0 | 91.8% |
| 6.6.164 | 1961 | 1824 | 683 | 0 | 6 | 131 | 0 | 0 | 93.0% |
| 6.12.121 | 2025 | 1831 | 692 | 0 | 10 | 184 | 0 | 0 | 90.4% |
| 6.18.67 | 2077 | 1863 | 691 | 0 | 8 | 206 | 0 | 0 | 89.7% |
| 6.19.12 | 2105 | 1871 | 691 | 0 | 24 | 210 | 0 | 0 | 88.9% |
| 7.0.13 | 2141 | 1887 | 656 | 0 | 18 | 236 | 0 | 0 | 88.1% |
| 7.1.12 | 2145 | 1887 | 597 | 1 | 21 | 236 | 0 | 0 | 88.0% |
| 7.2.7 | 2146 | 1896 | 599 | 1 | 14 | 235 | 0 | 0 | 88.4% |
| 7.3.8 | 2147 | 1898 | 594 | 0 | 14 | 235 | 0 | 0 | 88.4% |
| **total** | 24824 | 22700 | 8006 | 2 | 205 | 1917 | 0 | 0 | 91.4% |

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
