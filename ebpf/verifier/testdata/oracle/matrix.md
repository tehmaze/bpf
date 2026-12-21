# Verifier agreement matrix

How often `ebpf/verifier` gives the verdict of the Linux verifier, on the cases of
`verdicts.tsv` that a kernel judged (it accepted or rejected the program).
"agree-kind" is the part of "agree" where both reject and the kinds match;
"agreement" is agree over judged. Regenerate it with:

    BPF_SELFTESTS_DIR=$PWD/build/selftests go test -C internal/harness ./agreement -run TestAgreement -update-agreement

## selftests

| kernel | judged | agree | agree-kind | we-accept-kernel-rejects | we-reject-kernel-accepts | not-judged | panic | timeout | agreement |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| 4.19.322 | 993 | 920 | 319 | 0 | 1 | 72 | 0 | 0 | 92.6% |
| 5.4.296 | 1632 | 1519 | 539 | 0 | 5 | 108 | 0 | 0 | 93.1% |
| 5.10.270 | 1606 | 1449 | 511 | 0 | 27 | 130 | 0 | 0 | 90.2% |
| 5.15.221 | 1684 | 1482 | 515 | 0 | 27 | 175 | 0 | 0 | 88.0% |
| 6.1.194 | 1686 | 1451 | 509 | 0 | 14 | 221 | 0 | 0 | 86.1% |
| 6.6.164 | 1701 | 1455 | 528 | 0 | 4 | 242 | 0 | 0 | 85.5% |
| 6.12.121 | 1719 | 1463 | 525 | 0 | 10 | 246 | 0 | 0 | 85.1% |
| 6.18.67 | 1719 | 1463 | 516 | 0 | 9 | 247 | 0 | 0 | 85.1% |
| 6.19.12 | 1747 | 1451 | 511 | 0 | 17 | 279 | 0 | 0 | 83.1% |
| 7.0.13 | 1746 | 1458 | 464 | 0 | 13 | 275 | 0 | 0 | 83.5% |
| 7.1.12 | 1746 | 1452 | 437 | 1 | 18 | 275 | 0 | 0 | 83.2% |
| 7.2.7 | 1747 | 1457 | 437 | 1 | 14 | 275 | 0 | 0 | 83.4% |
| 7.3.8 | 1747 | 1457 | 434 | 0 | 15 | 275 | 0 | 0 | 83.4% |
| **total** | 21473 | 18477 | 6245 | 2 | 174 | 2820 | 0 | 0 | 86.0% |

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
