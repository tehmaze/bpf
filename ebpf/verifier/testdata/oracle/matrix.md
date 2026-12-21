# Verifier agreement matrix

How often `ebpf/verifier` gives the verdict of the Linux verifier, on the cases of
`verdicts.tsv` that a kernel judged (it accepted or rejected the program).
"agree-kind" is the part of "agree" where both reject and the kinds match;
"agreement" is agree over judged. Regenerate it with:

    BPF_SELFTESTS_DIR=$PWD/build/selftests go test -C internal/harness ./agreement -run TestAgreement -update-agreement

## selftests

| kernel | judged | agree | agree-kind | we-accept-kernel-rejects | we-reject-kernel-accepts | not-judged | panic | timeout | agreement |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| 4.19.322 | 993 | 960 | 348 | 0 | 1 | 32 | 0 | 0 | 96.7% |
| 5.4.296 | 1634 | 1568 | 565 | 0 | 6 | 60 | 0 | 0 | 96.0% |
| 5.10.270 | 1682 | 1571 | 573 | 0 | 32 | 79 | 0 | 0 | 93.4% |
| 5.15.221 | 1787 | 1609 | 576 | 0 | 32 | 146 | 0 | 0 | 90.0% |
| 6.1.194 | 1821 | 1582 | 573 | 0 | 19 | 220 | 0 | 0 | 86.9% |
| 6.6.164 | 1863 | 1627 | 606 | 0 | 7 | 229 | 0 | 0 | 87.3% |
| 6.12.121 | 1927 | 1635 | 613 | 0 | 11 | 281 | 0 | 0 | 84.8% |
| 6.18.67 | 1947 | 1637 | 599 | 0 | 10 | 300 | 0 | 0 | 84.1% |
| 6.19.12 | 1975 | 1618 | 589 | 0 | 25 | 332 | 0 | 0 | 81.9% |
| 7.0.13 | 1982 | 1626 | 545 | 0 | 19 | 337 | 0 | 0 | 82.0% |
| 7.1.12 | 1986 | 1625 | 516 | 1 | 23 | 337 | 0 | 0 | 81.8% |
| 7.2.7 | 1987 | 1634 | 518 | 1 | 16 | 336 | 0 | 0 | 82.2% |
| 7.3.8 | 1988 | 1634 | 515 | 0 | 17 | 337 | 0 | 0 | 82.2% |
| **total** | 23572 | 20326 | 7136 | 2 | 218 | 3026 | 0 | 0 | 86.2% |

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
