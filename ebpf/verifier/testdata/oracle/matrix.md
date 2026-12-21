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
| 6.1.194 | 1871 | 1649 | 602 | 0 | 19 | 203 | 0 | 0 | 88.1% |
| 6.6.164 | 1961 | 1696 | 634 | 0 | 7 | 258 | 0 | 0 | 86.5% |
| 6.12.121 | 2025 | 1703 | 641 | 0 | 11 | 311 | 0 | 0 | 84.1% |
| 6.18.67 | 2077 | 1706 | 629 | 0 | 10 | 361 | 0 | 0 | 82.1% |
| 6.19.12 | 2105 | 1686 | 618 | 0 | 26 | 393 | 0 | 0 | 80.1% |
| 7.0.13 | 2142 | 1694 | 574 | 0 | 20 | 428 | 0 | 0 | 79.1% |
| 7.1.12 | 2146 | 1694 | 544 | 1 | 23 | 428 | 0 | 0 | 78.9% |
| 7.2.7 | 2147 | 1703 | 546 | 1 | 16 | 427 | 0 | 0 | 79.3% |
| 7.3.8 | 2148 | 1703 | 543 | 0 | 17 | 428 | 0 | 0 | 79.3% |
| **total** | 24828 | 21185 | 7444 | 2 | 220 | 3421 | 0 | 0 | 85.3% |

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
