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
| 6.6.164 | 1701 | 1480 | 536 | 0 | 4 | 217 | 0 | 0 | 87.0% |
| 6.12.121 | 1719 | 1488 | 533 | 0 | 10 | 221 | 0 | 0 | 86.6% |
| 6.18.67 | 1719 | 1488 | 523 | 0 | 9 | 222 | 0 | 0 | 86.6% |
| 6.19.12 | 1747 | 1476 | 517 | 0 | 17 | 254 | 0 | 0 | 84.5% |
| 7.0.13 | 1746 | 1483 | 470 | 0 | 13 | 250 | 0 | 0 | 84.9% |
| 7.1.12 | 1746 | 1477 | 443 | 1 | 18 | 250 | 0 | 0 | 84.6% |
| 7.2.7 | 1747 | 1482 | 444 | 1 | 14 | 250 | 0 | 0 | 84.8% |
| 7.3.8 | 1747 | 1482 | 441 | 0 | 15 | 250 | 0 | 0 | 84.8% |
| **total** | 21473 | 18677 | 6300 | 2 | 174 | 2620 | 0 | 0 | 87.0% |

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
