# Verifier agreement matrix

How often `ebpf/verifier` gives the verdict of the Linux verifier, on the cases of
`verdicts.tsv` that a kernel judged (it accepted or rejected the program).
"agree-kind" is the part of "agree" where both reject and the kinds match;
"agreement" is agree over judged. Regenerate it with:

    BPF_SELFTESTS_DIR=$PWD/build/selftests go test -C internal/harness ./agreement -run TestAgreement -update-agreement

## selftests

| kernel | judged | agree | agree-kind | we-accept-kernel-rejects | we-reject-kernel-accepts | not-judged | panic | timeout | agreement |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| 4.19.322 | 993 | 958 | 347 | 0 | 1 | 34 | 0 | 0 | 96.5% |
| 5.4.296 | 1634 | 1563 | 564 | 0 | 6 | 65 | 0 | 0 | 95.7% |
| 5.10.270 | 1636 | 1530 | 555 | 0 | 32 | 74 | 0 | 0 | 93.5% |
| 5.15.221 | 1727 | 1568 | 564 | 0 | 32 | 127 | 0 | 0 | 90.8% |
| 6.1.194 | 1751 | 1543 | 558 | 0 | 19 | 189 | 0 | 0 | 88.1% |
| 6.6.164 | 1781 | 1583 | 591 | 0 | 7 | 191 | 0 | 0 | 88.9% |
| 6.12.121 | 1824 | 1594 | 588 | 0 | 11 | 219 | 0 | 0 | 87.4% |
| 6.18.67 | 1843 | 1595 | 577 | 0 | 10 | 238 | 0 | 0 | 86.5% |
| 6.19.12 | 1871 | 1577 | 567 | 0 | 24 | 270 | 0 | 0 | 84.3% |
| 7.0.13 | 1871 | 1585 | 523 | 0 | 18 | 268 | 0 | 0 | 84.7% |
| 7.1.12 | 1871 | 1579 | 496 | 1 | 23 | 268 | 0 | 0 | 84.4% |
| 7.2.7 | 1872 | 1588 | 498 | 1 | 16 | 267 | 0 | 0 | 84.8% |
| 7.3.8 | 1873 | 1588 | 495 | 0 | 17 | 268 | 0 | 0 | 84.8% |
| **total** | 22547 | 19851 | 6923 | 2 | 216 | 2478 | 0 | 0 | 88.0% |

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
