# Verifier agreement matrix

How often `ebpf/verifier` gives the verdict of the Linux verifier, on the cases of
`verdicts.tsv` that a kernel judged (it accepted or rejected the program).
"agree-kind" is the part of "agree" where both reject and the kinds match;
"agreement" is agree over judged. Regenerate it with:

    BPF_SELFTESTS_DIR=$PWD/build/selftests go test -C internal/harness ./agreement -run TestAgreement -update-agreement

## selftests

| kernel | judged | agree | agree-kind | we-accept-kernel-rejects | we-reject-kernel-accepts | not-judged | panic | timeout | agreement |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| 4.19.322 | 993 | 933 | 330 | 0 | 1 | 59 | 0 | 0 | 94.0% |
| 5.4.296 | 1632 | 1536 | 549 | 0 | 6 | 90 | 0 | 0 | 94.1% |
| 5.10.270 | 1606 | 1475 | 525 | 0 | 28 | 103 | 0 | 0 | 91.8% |
| 5.15.221 | 1684 | 1509 | 534 | 0 | 28 | 147 | 0 | 0 | 89.6% |
| 6.1.194 | 1686 | 1484 | 527 | 0 | 15 | 187 | 0 | 0 | 88.0% |
| 6.6.164 | 1701 | 1514 | 555 | 0 | 4 | 183 | 0 | 0 | 89.0% |
| 6.12.121 | 1719 | 1522 | 552 | 0 | 10 | 187 | 0 | 0 | 88.5% |
| 6.18.67 | 1719 | 1523 | 542 | 0 | 9 | 187 | 0 | 0 | 88.6% |
| 6.19.12 | 1747 | 1510 | 535 | 0 | 18 | 219 | 0 | 0 | 86.4% |
| 7.0.13 | 1746 | 1517 | 488 | 0 | 14 | 215 | 0 | 0 | 86.9% |
| 7.1.12 | 1746 | 1511 | 461 | 1 | 19 | 215 | 0 | 0 | 86.5% |
| 7.2.7 | 1747 | 1517 | 463 | 1 | 14 | 215 | 0 | 0 | 86.8% |
| 7.3.8 | 1747 | 1517 | 460 | 0 | 15 | 215 | 0 | 0 | 86.8% |
| **total** | 21473 | 19068 | 6521 | 2 | 181 | 2222 | 0 | 0 | 88.8% |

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
