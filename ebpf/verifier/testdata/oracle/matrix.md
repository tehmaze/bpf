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
| 5.4.296 | 1632 | 1475 | 511 | 0 | 5 | 152 | 0 | 0 | 90.4% |
| 5.10.270 | 1606 | 1404 | 484 | 0 | 27 | 175 | 0 | 0 | 87.4% |
| 5.15.221 | 1684 | 1437 | 488 | 0 | 27 | 220 | 0 | 0 | 85.3% |
| 6.1.194 | 1686 | 1406 | 482 | 0 | 14 | 266 | 0 | 0 | 83.4% |
| 6.6.164 | 1701 | 1410 | 501 | 0 | 4 | 287 | 0 | 0 | 82.9% |
| 6.12.121 | 1719 | 1418 | 498 | 0 | 10 | 291 | 0 | 0 | 82.5% |
| 6.18.67 | 1719 | 1418 | 489 | 0 | 9 | 292 | 0 | 0 | 82.5% |
| 6.19.12 | 1747 | 1406 | 484 | 0 | 17 | 324 | 0 | 0 | 80.5% |
| 7.0.13 | 1746 | 1413 | 437 | 0 | 13 | 320 | 0 | 0 | 80.9% |
| 7.1.12 | 1746 | 1407 | 410 | 1 | 18 | 320 | 0 | 0 | 80.6% |
| 7.2.7 | 1747 | 1412 | 411 | 1 | 14 | 320 | 0 | 0 | 80.8% |
| 7.3.8 | 1747 | 1412 | 408 | 0 | 15 | 320 | 0 | 0 | 80.8% |
| **total** | 21473 | 17938 | 5922 | 2 | 174 | 3359 | 0 | 0 | 83.5% |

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
