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
| 5.4.296 | 1650 | 1619 | 581 | 0 | 6 | 25 | 0 | 0 | 98.1% |
| 5.10.270 | 1724 | 1650 | 586 | 0 | 32 | 42 | 0 | 0 | 95.7% |
| 5.15.221 | 1836 | 1732 | 606 | 0 | 32 | 72 | 0 | 0 | 94.3% |
| 6.1.194 | 1871 | 1707 | 635 | 0 | 19 | 145 | 0 | 0 | 91.2% |
| 6.6.164 | 1961 | 1800 | 679 | 0 | 7 | 154 | 0 | 0 | 91.8% |
| 6.12.121 | 2025 | 1807 | 688 | 0 | 11 | 207 | 0 | 0 | 89.2% |
| 6.18.67 | 2077 | 1838 | 687 | 0 | 10 | 229 | 0 | 0 | 88.5% |
| 6.19.12 | 2105 | 1818 | 676 | 0 | 26 | 261 | 0 | 0 | 86.4% |
| 7.0.13 | 2142 | 1833 | 640 | 0 | 20 | 289 | 0 | 0 | 85.6% |
| 7.1.12 | 2146 | 1832 | 580 | 1 | 23 | 290 | 0 | 0 | 85.4% |
| 7.2.7 | 2147 | 1841 | 582 | 1 | 16 | 289 | 0 | 0 | 85.7% |
| 7.3.8 | 2148 | 1842 | 579 | 0 | 17 | 289 | 0 | 0 | 85.8% |
| **total** | 24828 | 22306 | 7877 | 2 | 220 | 2300 | 0 | 0 | 89.8% |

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
