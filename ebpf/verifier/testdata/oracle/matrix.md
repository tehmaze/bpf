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
| 5.15.221 | 1836 | 1756 | 621 | 0 | 33 | 47 | 0 | 0 | 95.6% |
| 6.1.194 | 1871 | 1731 | 650 | 0 | 20 | 120 | 0 | 0 | 92.5% |
| 6.6.164 | 1961 | 1837 | 691 | 0 | 8 | 116 | 0 | 0 | 93.7% |
| 6.12.121 | 2025 | 1844 | 697 | 0 | 11 | 170 | 0 | 0 | 91.1% |
| 6.18.67 | 2077 | 1873 | 696 | 0 | 11 | 193 | 0 | 0 | 90.2% |
| 6.19.12 | 2105 | 1882 | 696 | 0 | 26 | 197 | 0 | 0 | 89.4% |
| 7.0.13 | 2141 | 1896 | 659 | 0 | 20 | 225 | 0 | 0 | 88.6% |
| 7.1.12 | 2145 | 1896 | 600 | 1 | 23 | 225 | 0 | 0 | 88.4% |
| 7.2.7 | 2146 | 1906 | 603 | 1 | 16 | 223 | 0 | 0 | 88.8% |
| 7.3.8 | 2147 | 1909 | 599 | 0 | 15 | 223 | 0 | 0 | 88.9% |
| **total** | 24824 | 22812 | 8058 | 2 | 222 | 1788 | 0 | 0 | 91.9% |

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
