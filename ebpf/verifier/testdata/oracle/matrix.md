# Verifier agreement matrix

How often `ebpf/verifier` gives the verdict of the Linux verifier, on the cases of
`verdicts.tsv` that a kernel judged (it accepted or rejected the program).
"agree-kind" is the part of "agree" where both reject and the kinds match;
"agreement" is agree over judged. Regenerate it with:

    BPF_SELFTESTS_DIR=$PWD/build/selftests go test -C internal/harness ./agreement -run TestAgreement -update-agreement

## selftests

| kernel | judged | agree | agree-kind | we-accept-kernel-rejects | we-reject-kernel-accepts | not-judged | panic | timeout | agreement |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| 4.19.322 | 993 | 930 | 328 | 0 | 1 | 62 | 0 | 0 | 93.7% |
| 5.4.296 | 1632 | 1533 | 551 | 0 | 6 | 93 | 0 | 0 | 93.9% |
| 5.10.270 | 1606 | 1463 | 523 | 0 | 28 | 115 | 0 | 0 | 91.1% |
| 5.15.221 | 1684 | 1496 | 527 | 0 | 28 | 160 | 0 | 0 | 88.8% |
| 6.1.194 | 1686 | 1465 | 521 | 0 | 15 | 206 | 0 | 0 | 86.9% |
| 6.6.164 | 1701 | 1495 | 549 | 0 | 4 | 202 | 0 | 0 | 87.9% |
| 6.12.121 | 1719 | 1503 | 546 | 0 | 10 | 206 | 0 | 0 | 87.4% |
| 6.18.67 | 1719 | 1503 | 536 | 0 | 9 | 207 | 0 | 0 | 87.4% |
| 6.19.12 | 1747 | 1490 | 529 | 0 | 18 | 239 | 0 | 0 | 85.3% |
| 7.0.13 | 1746 | 1497 | 482 | 0 | 14 | 235 | 0 | 0 | 85.7% |
| 7.1.12 | 1746 | 1491 | 455 | 1 | 19 | 235 | 0 | 0 | 85.4% |
| 7.2.7 | 1747 | 1497 | 457 | 1 | 14 | 235 | 0 | 0 | 85.7% |
| 7.3.8 | 1747 | 1497 | 454 | 0 | 15 | 235 | 0 | 0 | 85.7% |
| **total** | 21473 | 18860 | 6458 | 2 | 181 | 2430 | 0 | 0 | 87.8% |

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
