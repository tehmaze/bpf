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
| 5.15.221 | 1836 | 1695 | 588 | 0 | 32 | 109 | 0 | 0 | 92.3% |
| 6.1.194 | 1871 | 1663 | 605 | 0 | 19 | 189 | 0 | 0 | 88.9% |
| 6.6.164 | 1961 | 1762 | 655 | 0 | 7 | 192 | 0 | 0 | 89.9% |
| 6.12.121 | 2025 | 1769 | 662 | 0 | 11 | 245 | 0 | 0 | 87.4% |
| 6.18.67 | 2077 | 1800 | 661 | 0 | 10 | 267 | 0 | 0 | 86.7% |
| 6.19.12 | 2105 | 1780 | 650 | 0 | 26 | 299 | 0 | 0 | 84.6% |
| 7.0.13 | 2142 | 1788 | 606 | 0 | 20 | 334 | 0 | 0 | 83.5% |
| 7.1.12 | 2146 | 1788 | 577 | 1 | 23 | 334 | 0 | 0 | 83.3% |
| 7.2.7 | 2147 | 1797 | 579 | 1 | 16 | 333 | 0 | 0 | 83.7% |
| 7.3.8 | 2148 | 1798 | 576 | 0 | 17 | 333 | 0 | 0 | 83.7% |
| **total** | 24828 | 21896 | 7684 | 2 | 220 | 2710 | 0 | 0 | 88.2% |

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
