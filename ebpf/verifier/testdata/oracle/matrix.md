# Verifier agreement matrix

How often `ebpf/verifier` gives the verdict of the Linux verifier, on the cases of
`verdicts.tsv` that a kernel judged (it accepted or rejected the program).
"agree-kind" is the part of "agree" where both reject and the kinds match;
"agreement" is agree over judged. Regenerate it with:

    BPF_SELFTESTS_DIR=$PWD/build/selftests go test ./ebpf/verifier -run TestAgreement -update-agreement

## selftests

| kernel | judged | agree | agree-kind | we-accept-kernel-rejects | we-reject-kernel-accepts | not-judged | panic | timeout | agreement |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| 4.19.322 | 993 | 752 | 256 | 2 | 2 | 237 | 0 | 0 | 75.7% |
| 5.4.296 | 1632 | 1065 | 345 | 53 | 9 | 505 | 0 | 0 | 65.3% |
| 5.10.270 | 1606 | 1040 | 326 | 47 | 29 | 490 | 0 | 0 | 64.8% |
| 5.15.221 | 1684 | 1052 | 326 | 47 | 29 | 556 | 0 | 0 | 62.5% |
| 6.1.194 | 1686 | 1024 | 315 | 47 | 43 | 572 | 0 | 0 | 60.7% |
| 6.6.164 | 1701 | 1078 | 366 | 20 | 16 | 587 | 0 | 0 | 63.4% |
| 6.12.121 | 1719 | 1076 | 353 | 18 | 23 | 602 | 0 | 0 | 62.6% |
| 6.18.67 | 1719 | 1081 | 356 | 8 | 28 | 602 | 0 | 0 | 62.9% |
| 6.19.12 | 1747 | 1085 | 355 | 7 | 53 | 602 | 0 | 0 | 62.1% |
| 7.0.13 | 1746 | 1087 | 308 | 9 | 48 | 602 | 0 | 0 | 62.3% |
| 7.1.12 | 1746 | 1085 | 304 | 9 | 50 | 602 | 0 | 0 | 62.1% |
| 7.2.7 | 1747 | 1089 | 307 | 9 | 47 | 602 | 0 | 0 | 62.3% |
| 7.3.8 | 1747 | 1088 | 305 | 7 | 50 | 602 | 0 | 0 | 62.3% |
| **total** | 21473 | 13602 | 4222 | 283 | 427 | 7161 | 0 | 0 | 63.3% |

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
