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
| 5.4.296 | 1650 | 1628 | 588 | 0 | 6 | 16 | 0 | 0 | 98.7% |
| 5.10.270 | 1724 | 1660 | 594 | 0 | 32 | 32 | 0 | 0 | 96.3% |
| 5.15.221 | 1836 | 1742 | 614 | 0 | 32 | 62 | 0 | 0 | 94.9% |
| 6.1.194 | 1871 | 1717 | 643 | 0 | 19 | 135 | 0 | 0 | 91.8% |
| 6.6.164 | 1961 | 1810 | 684 | 0 | 7 | 144 | 0 | 0 | 92.3% |
| 6.12.121 | 2025 | 1817 | 693 | 0 | 11 | 197 | 0 | 0 | 89.7% |
| 6.18.67 | 2077 | 1848 | 692 | 0 | 10 | 219 | 0 | 0 | 89.0% |
| 6.19.12 | 2105 | 1856 | 692 | 0 | 26 | 223 | 0 | 0 | 88.2% |
| 7.0.13 | 2142 | 1871 | 656 | 0 | 20 | 251 | 0 | 0 | 87.3% |
| 7.1.12 | 2146 | 1871 | 597 | 1 | 23 | 251 | 0 | 0 | 87.2% |
| 7.2.7 | 2147 | 1880 | 599 | 1 | 16 | 250 | 0 | 0 | 87.6% |
| 7.3.8 | 2148 | 1881 | 594 | 0 | 17 | 250 | 0 | 0 | 87.6% |
| **total** | 24828 | 22573 | 8008 | 2 | 220 | 2033 | 0 | 0 | 90.9% |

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
