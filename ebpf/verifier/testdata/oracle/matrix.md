# Verifier agreement matrix

How often `ebpf/verifier` gives the verdict of the Linux verifier, on the cases of
`verdicts.tsv` that a kernel judged (it accepted or rejected the program).
"agree-kind" is the part of "agree" where both reject and the kinds match;
"agreement" is agree over judged. Regenerate it with:

    BPF_SELFTESTS_DIR=$PWD/build/selftests go test -C internal/harness ./agreement -run TestAgreement -update-agreement

## selftests

| kernel | judged | agree | agree-kind | we-accept-kernel-rejects | we-reject-kernel-accepts | not-judged | panic | timeout | agreement |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| 4.19.322 | 993 | 947 | 337 | 0 | 1 | 45 | 0 | 0 | 95.4% |
| 5.4.296 | 1632 | 1550 | 556 | 0 | 6 | 76 | 0 | 0 | 95.0% |
| 5.10.270 | 1606 | 1489 | 532 | 0 | 28 | 89 | 0 | 0 | 92.7% |
| 5.15.221 | 1684 | 1523 | 541 | 0 | 28 | 133 | 0 | 0 | 90.4% |
| 6.1.194 | 1686 | 1498 | 534 | 0 | 15 | 173 | 0 | 0 | 88.8% |
| 6.6.164 | 1701 | 1528 | 562 | 0 | 4 | 169 | 0 | 0 | 89.8% |
| 6.12.121 | 1719 | 1536 | 559 | 0 | 10 | 173 | 0 | 0 | 89.4% |
| 6.18.67 | 1719 | 1537 | 549 | 0 | 9 | 173 | 0 | 0 | 89.4% |
| 6.19.12 | 1747 | 1524 | 542 | 0 | 18 | 205 | 0 | 0 | 87.2% |
| 7.0.13 | 1746 | 1531 | 495 | 0 | 14 | 201 | 0 | 0 | 87.7% |
| 7.1.12 | 1746 | 1525 | 468 | 1 | 19 | 201 | 0 | 0 | 87.3% |
| 7.2.7 | 1747 | 1531 | 470 | 1 | 14 | 201 | 0 | 0 | 87.6% |
| 7.3.8 | 1747 | 1531 | 467 | 0 | 15 | 201 | 0 | 0 | 87.6% |
| **total** | 21473 | 19250 | 6612 | 2 | 181 | 2040 | 0 | 0 | 89.6% |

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
