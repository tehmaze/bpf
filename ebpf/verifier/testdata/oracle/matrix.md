# Verifier agreement matrix

How often `ebpf/verifier` gives the verdict of the Linux verifier, on the cases of
`verdicts.tsv` that a kernel judged (it accepted or rejected the program).
"agree-kind" is the part of "agree" where both reject and the kinds match;
"agreement" is agree over judged. Regenerate it with:

    BPF_SELFTESTS_DIR=$PWD/build/selftests go test ./ebpf/verifier -run TestAgreement -update-agreement

## selftests

| kernel | judged | agree | agree-kind | we-accept-kernel-rejects | we-reject-kernel-accepts | not-judged | panic | timeout | agreement |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| 4.19.322 | 993 | 866 | 313 | 0 | 1 | 126 | 0 | 0 | 87.2% |
| 5.4.296 | 1632 | 1273 | 441 | 10 | 5 | 344 | 0 | 0 | 78.0% |
| 5.10.270 | 1606 | 1245 | 442 | 0 | 24 | 337 | 0 | 0 | 77.5% |
| 5.15.221 | 1684 | 1254 | 438 | 0 | 24 | 406 | 0 | 0 | 74.5% |
| 6.1.194 | 1686 | 1232 | 426 | 0 | 14 | 440 | 0 | 0 | 73.1% |
| 6.6.164 | 1701 | 1236 | 444 | 0 | 4 | 461 | 0 | 0 | 72.7% |
| 6.12.121 | 1719 | 1243 | 437 | 1 | 9 | 466 | 0 | 0 | 72.3% |
| 6.18.67 | 1719 | 1241 | 430 | 0 | 10 | 468 | 0 | 0 | 72.2% |
| 6.19.12 | 1747 | 1230 | 425 | 1 | 19 | 497 | 0 | 0 | 70.4% |
| 7.0.13 | 1746 | 1235 | 378 | 1 | 14 | 496 | 0 | 0 | 70.7% |
| 7.1.12 | 1746 | 1231 | 365 | 3 | 16 | 496 | 0 | 0 | 70.5% |
| 7.2.7 | 1747 | 1233 | 368 | 3 | 15 | 496 | 0 | 0 | 70.6% |
| 7.3.8 | 1747 | 1236 | 369 | 1 | 14 | 496 | 0 | 0 | 70.7% |
| **total** | 21473 | 15755 | 5276 | 20 | 169 | 5529 | 0 | 0 | 73.4% |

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
