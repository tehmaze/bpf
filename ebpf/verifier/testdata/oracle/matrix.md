# Verifier agreement matrix

How often `ebpf/verifier` gives the verdict of the Linux verifier, on the cases of
`verdicts.tsv` that a kernel judged (it accepted or rejected the program).
"agree-kind" is the part of "agree" where both reject and the kinds match;
"agreement" is agree over judged. Regenerate it with:

    BPF_SELFTESTS_DIR=$PWD/build/selftests go test ./ebpf/verifier -run TestAgreement -update-agreement

## selftests

| kernel | judged | agree | agree-kind | we-accept-kernel-rejects | we-reject-kernel-accepts | not-judged | panic | timeout | agreement |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| 4.19.322 | 993 | 915 | 299 | 2 | 5 | 71 | 0 | 0 | 92.1% |
| 5.4.296 | 1632 | 1355 | 412 | 60 | 12 | 205 | 0 | 0 | 83.0% |
| 5.10.270 | 1606 | 1300 | 406 | 51 | 34 | 221 | 0 | 0 | 80.9% |
| 5.15.221 | 1684 | 1340 | 416 | 54 | 41 | 249 | 0 | 0 | 79.6% |
| 6.1.194 | 1686 | 1269 | 402 | 54 | 58 | 305 | 0 | 0 | 75.3% |
| 6.6.164 | 1701 | 1330 | 452 | 28 | 26 | 317 | 0 | 0 | 78.2% |
| 6.12.121 | 1719 | 1336 | 442 | 28 | 35 | 320 | 0 | 0 | 77.7% |
| 6.18.67 | 1719 | 1340 | 443 | 14 | 41 | 324 | 0 | 0 | 78.0% |
| 6.19.12 | 1747 | 1343 | 442 | 14 | 66 | 324 | 0 | 0 | 76.9% |
| 7.0.13 | 1746 | 1345 | 396 | 16 | 61 | 324 | 0 | 0 | 77.0% |
| 7.1.12 | 1746 | 1338 | 373 | 15 | 69 | 324 | 0 | 0 | 76.6% |
| 7.2.7 | 1747 | 1343 | 376 | 16 | 64 | 324 | 0 | 0 | 76.9% |
| 7.3.8 | 1747 | 1342 | 374 | 14 | 67 | 324 | 0 | 0 | 76.8% |
| **total** | 21473 | 16896 | 5233 | 366 | 579 | 3632 | 0 | 0 | 78.7% |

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
