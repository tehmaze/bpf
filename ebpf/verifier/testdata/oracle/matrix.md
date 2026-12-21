# Verifier agreement matrix

How often `ebpf/verifier` gives the verdict of the Linux verifier, on the cases of
`verdicts.tsv` that a kernel judged (it accepted or rejected the program).
"agree-kind" is the part of "agree" where both reject and the kinds match;
"agreement" is agree over judged. Regenerate it with:

    BPF_SELFTESTS_DIR=$PWD/build/selftests go test -C internal/harness ./agreement -run TestAgreement -update-agreement

## selftests

| kernel | judged | agree | agree-kind | we-accept-kernel-rejects | we-reject-kernel-accepts | not-judged | panic | timeout | agreement |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| 4.19.322 | 996 | 963 | 348 | 0 | 1 | 32 | 0 | 0 | 96.7% |
| 5.4.296 | 1650 | 1584 | 565 | 0 | 6 | 60 | 0 | 0 | 96.0% |
| 5.10.270 | 1724 | 1613 | 573 | 0 | 32 | 79 | 0 | 0 | 93.6% |
| 5.15.221 | 1836 | 1657 | 576 | 0 | 32 | 147 | 0 | 0 | 90.3% |
| 6.1.194 | 1871 | 1604 | 587 | 0 | 19 | 248 | 0 | 0 | 85.7% |
| 6.6.164 | 1961 | 1650 | 619 | 0 | 7 | 304 | 0 | 0 | 84.1% |
| 6.12.121 | 2025 | 1658 | 626 | 0 | 11 | 356 | 0 | 0 | 81.9% |
| 6.18.67 | 2077 | 1660 | 612 | 0 | 10 | 407 | 0 | 0 | 79.9% |
| 6.19.12 | 2105 | 1640 | 601 | 0 | 26 | 439 | 0 | 0 | 77.9% |
| 7.0.13 | 2112 | 1648 | 557 | 0 | 20 | 444 | 0 | 0 | 78.0% |
| 7.1.12 | 2116 | 1648 | 529 | 1 | 23 | 444 | 0 | 0 | 77.9% |
| 7.2.7 | 2117 | 1657 | 531 | 1 | 16 | 443 | 0 | 0 | 78.3% |
| 7.3.8 | 2118 | 1657 | 528 | 0 | 17 | 444 | 0 | 0 | 78.2% |
| **total** | 24708 | 20639 | 7252 | 2 | 220 | 3847 | 0 | 0 | 83.5% |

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
