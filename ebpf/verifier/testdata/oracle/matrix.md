# Verifier agreement matrix

How often `ebpf/verifier` gives the verdict of the Linux verifier, on the cases of
`verdicts.tsv` that a kernel judged (it accepted or rejected the program).
"agree-kind" is the part of "agree" where both reject and the kinds match;
"agreement" is agree over judged. Regenerate it with:

    BPF_SELFTESTS_DIR=$PWD/build/selftests go test ./ebpf/verifier -run TestAgreement -update-agreement

## selftests

| kernel | judged | agree | agree-kind | we-accept-kernel-rejects | we-reject-kernel-accepts | not-judged | panic | timeout | agreement |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| 4.19.322 | 993 | 916 | 318 | 0 | 1 | 76 | 0 | 0 | 92.2% |
| 5.4.296 | 1632 | 1403 | 474 | 7 | 5 | 217 | 0 | 0 | 86.0% |
| 5.10.270 | 1606 | 1341 | 455 | 0 | 27 | 238 | 0 | 0 | 83.5% |
| 5.15.221 | 1684 | 1366 | 451 | 0 | 27 | 291 | 0 | 0 | 81.1% |
| 6.1.194 | 1686 | 1328 | 436 | 0 | 14 | 344 | 0 | 0 | 78.8% |
| 6.6.164 | 1701 | 1332 | 455 | 0 | 4 | 365 | 0 | 0 | 78.3% |
| 6.12.121 | 1719 | 1340 | 452 | 1 | 10 | 368 | 0 | 0 | 78.0% |
| 6.18.67 | 1719 | 1340 | 441 | 0 | 9 | 370 | 0 | 0 | 78.0% |
| 6.19.12 | 1747 | 1327 | 436 | 1 | 17 | 402 | 0 | 0 | 76.0% |
| 7.0.13 | 1746 | 1334 | 389 | 1 | 13 | 398 | 0 | 0 | 76.4% |
| 7.1.12 | 1746 | 1329 | 373 | 3 | 16 | 398 | 0 | 0 | 76.1% |
| 7.2.7 | 1747 | 1332 | 377 | 3 | 14 | 398 | 0 | 0 | 76.2% |
| 7.3.8 | 1747 | 1333 | 377 | 1 | 15 | 398 | 0 | 0 | 76.3% |
| **total** | 21473 | 17021 | 5434 | 17 | 172 | 4263 | 0 | 0 | 79.3% |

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
