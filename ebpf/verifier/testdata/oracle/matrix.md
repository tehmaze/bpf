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
| 5.10.270 | 1606 | 1472 | 523 | 0 | 28 | 106 | 0 | 0 | 91.7% |
| 5.15.221 | 1684 | 1506 | 532 | 0 | 28 | 150 | 0 | 0 | 89.4% |
| 6.1.194 | 1686 | 1481 | 525 | 0 | 15 | 190 | 0 | 0 | 87.8% |
| 6.6.164 | 1701 | 1511 | 553 | 0 | 4 | 186 | 0 | 0 | 88.8% |
| 6.12.121 | 1719 | 1519 | 550 | 0 | 10 | 190 | 0 | 0 | 88.4% |
| 6.18.67 | 1719 | 1520 | 540 | 0 | 9 | 190 | 0 | 0 | 88.4% |
| 6.19.12 | 1747 | 1507 | 533 | 0 | 18 | 222 | 0 | 0 | 86.3% |
| 7.0.13 | 1746 | 1514 | 486 | 0 | 14 | 218 | 0 | 0 | 86.7% |
| 7.1.12 | 1746 | 1508 | 459 | 1 | 19 | 218 | 0 | 0 | 86.4% |
| 7.2.7 | 1747 | 1514 | 461 | 1 | 14 | 218 | 0 | 0 | 86.7% |
| 7.3.8 | 1747 | 1514 | 458 | 0 | 15 | 218 | 0 | 0 | 86.7% |
| **total** | 21473 | 19035 | 6499 | 2 | 181 | 2255 | 0 | 0 | 88.6% |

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
