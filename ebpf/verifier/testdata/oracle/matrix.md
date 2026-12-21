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
| 5.4.296 | 1632 | 1439 | 488 | 0 | 5 | 188 | 0 | 0 | 88.2% |
| 5.10.270 | 1606 | 1368 | 466 | 0 | 27 | 211 | 0 | 0 | 85.2% |
| 5.15.221 | 1684 | 1401 | 470 | 0 | 27 | 256 | 0 | 0 | 83.2% |
| 6.1.194 | 1686 | 1370 | 464 | 0 | 14 | 302 | 0 | 0 | 81.3% |
| 6.6.164 | 1701 | 1374 | 485 | 0 | 4 | 323 | 0 | 0 | 80.8% |
| 6.12.121 | 1719 | 1382 | 482 | 0 | 10 | 327 | 0 | 0 | 80.4% |
| 6.18.67 | 1719 | 1382 | 473 | 0 | 9 | 328 | 0 | 0 | 80.4% |
| 6.19.12 | 1747 | 1370 | 468 | 0 | 17 | 360 | 0 | 0 | 78.4% |
| 7.0.13 | 1746 | 1377 | 421 | 0 | 13 | 356 | 0 | 0 | 78.9% |
| 7.1.12 | 1746 | 1371 | 394 | 1 | 18 | 356 | 0 | 0 | 78.5% |
| 7.2.7 | 1747 | 1376 | 398 | 1 | 14 | 356 | 0 | 0 | 78.8% |
| 7.3.8 | 1747 | 1376 | 395 | 0 | 15 | 356 | 0 | 0 | 78.8% |
| **total** | 21473 | 17506 | 5723 | 2 | 174 | 3791 | 0 | 0 | 81.5% |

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
