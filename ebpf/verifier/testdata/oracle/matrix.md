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
| 5.10.270 | 1724 | 1662 | 594 | 0 | 31 | 31 | 0 | 0 | 96.4% |
| 5.15.221 | 1836 | 1752 | 619 | 0 | 32 | 52 | 0 | 0 | 95.4% |
| 6.1.194 | 1871 | 1727 | 648 | 0 | 19 | 125 | 0 | 0 | 92.3% |
| 6.6.164 | 1961 | 1832 | 688 | 0 | 7 | 122 | 0 | 0 | 93.4% |
| 6.12.121 | 2025 | 1837 | 694 | 0 | 11 | 177 | 0 | 0 | 90.7% |
| 6.18.67 | 2077 | 1869 | 693 | 0 | 9 | 199 | 0 | 0 | 90.0% |
| 6.19.12 | 2105 | 1877 | 693 | 0 | 25 | 203 | 0 | 0 | 89.2% |
| 7.0.13 | 2141 | 1893 | 658 | 0 | 19 | 229 | 0 | 0 | 88.4% |
| 7.1.12 | 2145 | 1893 | 599 | 1 | 22 | 229 | 0 | 0 | 88.3% |
| 7.2.7 | 2146 | 1903 | 602 | 1 | 15 | 227 | 0 | 0 | 88.7% |
| 7.3.8 | 2147 | 1906 | 598 | 0 | 14 | 227 | 0 | 0 | 88.8% |
| **total** | 24824 | 22772 | 8038 | 2 | 211 | 1839 | 0 | 0 | 91.7% |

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
