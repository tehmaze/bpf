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
| 5.15.221 | 1684 | 1388 | 466 | 0 | 27 | 269 | 0 | 0 | 82.4% |
| 6.1.194 | 1686 | 1357 | 460 | 0 | 14 | 315 | 0 | 0 | 80.5% |
| 6.6.164 | 1701 | 1361 | 479 | 0 | 4 | 336 | 0 | 0 | 80.0% |
| 6.12.121 | 1719 | 1369 | 476 | 1 | 10 | 339 | 0 | 0 | 79.6% |
| 6.18.67 | 1719 | 1369 | 465 | 0 | 9 | 341 | 0 | 0 | 79.6% |
| 6.19.12 | 1747 | 1356 | 460 | 1 | 17 | 373 | 0 | 0 | 77.6% |
| 7.0.13 | 1746 | 1363 | 413 | 1 | 13 | 369 | 0 | 0 | 78.1% |
| 7.1.12 | 1746 | 1358 | 385 | 3 | 16 | 369 | 0 | 0 | 77.8% |
| 7.2.7 | 1747 | 1361 | 389 | 3 | 14 | 369 | 0 | 0 | 77.9% |
| 7.3.8 | 1747 | 1362 | 388 | 1 | 15 | 369 | 0 | 0 | 78.0% |
| **total** | 21473 | 17342 | 5644 | 17 | 172 | 3942 | 0 | 0 | 80.8% |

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
