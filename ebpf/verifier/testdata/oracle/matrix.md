# Verifier agreement matrix

How often `ebpf/verifier` gives the verdict of the Linux verifier, on the cases of
`verdicts.tsv` that a kernel judged (it accepted or rejected the program).
"agree-kind" is the part of "agree" where both reject and the kinds match;
"agreement" is agree over judged. Regenerate it with:

    BPF_SELFTESTS_DIR=$PWD/build/selftests go test ./ebpf/verifier -run TestAgreement -update-agreement

## selftests

| kernel | judged | agree | agree-kind | we-accept-kernel-rejects | we-reject-kernel-accepts | not-judged | panic | timeout | agreement |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| 4.19.322 | 993 | 920 | 319 | 0 | 1 | 72 | 0 | 0 | 92.6% |
| 5.4.296 | 1632 | 1421 | 480 | 7 | 5 | 199 | 0 | 0 | 87.1% |
| 5.10.270 | 1606 | 1357 | 464 | 0 | 27 | 222 | 0 | 0 | 84.5% |
| 5.15.221 | 1684 | 1382 | 460 | 0 | 27 | 275 | 0 | 0 | 82.1% |
| 6.1.194 | 1686 | 1342 | 445 | 0 | 14 | 330 | 0 | 0 | 79.6% |
| 6.6.164 | 1701 | 1346 | 464 | 0 | 4 | 351 | 0 | 0 | 79.1% |
| 6.12.121 | 1719 | 1354 | 461 | 1 | 10 | 354 | 0 | 0 | 78.8% |
| 6.18.67 | 1719 | 1354 | 450 | 0 | 9 | 356 | 0 | 0 | 78.8% |
| 6.19.12 | 1747 | 1341 | 445 | 1 | 17 | 388 | 0 | 0 | 76.8% |
| 7.0.13 | 1746 | 1348 | 398 | 1 | 13 | 384 | 0 | 0 | 77.2% |
| 7.1.12 | 1746 | 1343 | 380 | 3 | 16 | 384 | 0 | 0 | 76.9% |
| 7.2.7 | 1747 | 1346 | 384 | 3 | 14 | 384 | 0 | 0 | 77.0% |
| 7.3.8 | 1747 | 1347 | 383 | 1 | 15 | 384 | 0 | 0 | 77.1% |
| **total** | 21473 | 17201 | 5533 | 17 | 172 | 4083 | 0 | 0 | 80.1% |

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
