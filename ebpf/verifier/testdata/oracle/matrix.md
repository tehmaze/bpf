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
| 5.10.270 | 1682 | 1536 | 560 | 0 | 32 | 114 | 0 | 0 | 91.3% |
| 5.15.221 | 1787 | 1574 | 569 | 0 | 32 | 181 | 0 | 0 | 88.1% |
| 6.1.194 | 1821 | 1549 | 563 | 0 | 19 | 253 | 0 | 0 | 85.1% |
| 6.6.164 | 1863 | 1589 | 596 | 0 | 7 | 267 | 0 | 0 | 85.3% |
| 6.12.121 | 1927 | 1600 | 593 | 0 | 11 | 316 | 0 | 0 | 83.0% |
| 6.18.67 | 1947 | 1601 | 582 | 0 | 10 | 336 | 0 | 0 | 82.2% |
| 6.19.12 | 1975 | 1583 | 572 | 0 | 24 | 368 | 0 | 0 | 80.2% |
| 7.0.13 | 1982 | 1591 | 528 | 0 | 18 | 373 | 0 | 0 | 80.3% |
| 7.1.12 | 1986 | 1585 | 501 | 1 | 23 | 377 | 0 | 0 | 79.8% |
| 7.2.7 | 1987 | 1594 | 503 | 1 | 16 | 376 | 0 | 0 | 80.2% |
| 7.3.8 | 1988 | 1594 | 500 | 0 | 17 | 377 | 0 | 0 | 80.2% |
| **total** | 23572 | 19924 | 6980 | 2 | 216 | 3430 | 0 | 0 | 84.5% |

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
