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
| 5.4.296 | 1632 | 1408 | 476 | 7 | 5 | 212 | 0 | 0 | 86.3% |
| 5.10.270 | 1606 | 1345 | 457 | 0 | 27 | 234 | 0 | 0 | 83.7% |
| 5.15.221 | 1684 | 1370 | 453 | 0 | 27 | 287 | 0 | 0 | 81.4% |
| 6.1.194 | 1686 | 1332 | 438 | 0 | 14 | 340 | 0 | 0 | 79.0% |
| 6.6.164 | 1701 | 1336 | 457 | 0 | 4 | 361 | 0 | 0 | 78.5% |
| 6.12.121 | 1719 | 1344 | 454 | 1 | 10 | 364 | 0 | 0 | 78.2% |
| 6.18.67 | 1719 | 1344 | 443 | 0 | 9 | 366 | 0 | 0 | 78.2% |
| 6.19.12 | 1747 | 1331 | 438 | 1 | 17 | 398 | 0 | 0 | 76.2% |
| 7.0.13 | 1746 | 1338 | 391 | 1 | 13 | 394 | 0 | 0 | 76.6% |
| 7.1.12 | 1746 | 1333 | 375 | 3 | 16 | 394 | 0 | 0 | 76.3% |
| 7.2.7 | 1747 | 1336 | 379 | 3 | 14 | 394 | 0 | 0 | 76.5% |
| 7.3.8 | 1747 | 1337 | 379 | 1 | 15 | 394 | 0 | 0 | 76.5% |
| **total** | 21473 | 17074 | 5459 | 17 | 172 | 4210 | 0 | 0 | 79.5% |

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
