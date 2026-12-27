# Verifier agreement matrix

How often `ebpf/verifier` gives the verdict of the Linux verifier, on the cases of
`verdicts.tsv` that a kernel judged (it accepted or rejected the program).
"agree-kind" is the part of "agree" where both reject and the kinds match;
"agreement" is agree over judged. Regenerate it with:

    BPF_SELFTESTS_DIR=$PWD/build/selftests go test -C internal/harness ./agreement -run TestAgreement -update-agreement

## selftests

| kernel | judged | agree | agree-kind | we-accept-kernel-rejects | we-reject-kernel-accepts | not-judged | panic | timeout | agreement |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| 4.19.322 | 997 | 993 | 362 | 0 | 1 | 3 | 0 | 0 | 99.6% |
| 5.4.296 | 1651 | 1630 | 590 | 0 | 6 | 15 | 0 | 0 | 98.7% |
| 5.10.270 | 1851 | 1699 | 600 | 0 | 32 | 120 | 0 | 0 | 91.8% |
| 5.15.221 | 1993 | 1794 | 628 | 0 | 33 | 166 | 0 | 0 | 90.0% |
| 6.1.196 | 2034 | 1761 | 658 | 0 | 23 | 250 | 0 | 0 | 86.6% |
| 6.6.166 | 2044 | 1844 | 696 | 0 | 8 | 192 | 0 | 0 | 90.2% |
| 6.12.123 | 2085 | 1845 | 697 | 0 | 11 | 229 | 0 | 0 | 88.5% |
| 6.18.70 | 2086 | 1873 | 696 | 0 | 11 | 202 | 0 | 0 | 89.8% |
| 6.19.12 | 2114 | 1882 | 696 | 0 | 26 | 206 | 0 | 0 | 89.0% |
| 7.0.13 | 2143 | 1896 | 659 | 0 | 20 | 227 | 0 | 0 | 88.5% |
| 7.1.12 | 2146 | 1897 | 601 | 0 | 23 | 226 | 0 | 0 | 88.4% |
| 7.2.7 | 2147 | 1907 | 604 | 0 | 16 | 224 | 0 | 0 | 88.8% |
| 7.3.10 | 2148 | 1909 | 599 | 0 | 15 | 224 | 0 | 0 | 88.9% |
| 7.4 | 2118 | 1902 | 586 | 0 | 15 | 201 | 0 | 0 | 89.8% |
| **total** | 27557 | 24832 | 8672 | 0 | 240 | 2485 | 0 | 0 | 90.1% |

## verifier-clang

| kernel | judged | agree | agree-kind | we-accept-kernel-rejects | we-reject-kernel-accepts | not-judged | panic | timeout | agreement |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| 4.19.322 | 47 | 47 | 33 | 0 | 0 | 0 | 0 | 0 | 100.0% |
| 5.4.296 | 47 | 47 | 40 | 0 | 0 | 0 | 0 | 0 | 100.0% |
| 5.10.270 | 47 | 47 | 40 | 0 | 0 | 0 | 0 | 0 | 100.0% |
| 5.15.221 | 47 | 47 | 44 | 0 | 0 | 0 | 0 | 0 | 100.0% |
| 6.1.196 | 47 | 47 | 44 | 0 | 0 | 0 | 0 | 0 | 100.0% |
| 6.6.166 | 47 | 47 | 47 | 0 | 0 | 0 | 0 | 0 | 100.0% |
| 6.12.123 | 47 | 47 | 47 | 0 | 0 | 0 | 0 | 0 | 100.0% |
| 6.18.70 | 47 | 47 | 47 | 0 | 0 | 0 | 0 | 0 | 100.0% |
| 6.19.12 | 47 | 47 | 47 | 0 | 0 | 0 | 0 | 0 | 100.0% |
| 7.0.13 | 47 | 47 | 47 | 0 | 0 | 0 | 0 | 0 | 100.0% |
| 7.1.12 | 47 | 47 | 47 | 0 | 0 | 0 | 0 | 0 | 100.0% |
| 7.2.7 | 47 | 47 | 47 | 0 | 0 | 0 | 0 | 0 | 100.0% |
| 7.3.10 | 47 | 47 | 47 | 0 | 0 | 0 | 0 | 0 | 100.0% |
| 7.4 | 47 | 47 | 47 | 0 | 0 | 0 | 0 | 0 | 100.0% |
| **total** | 658 | 658 | 624 | 0 | 0 | 0 | 0 | 0 | 100.0% |
