# Verifier agreement matrix

How often `ebpf/verifier` gives the verdict of the Linux verifier, on the cases of
`verdicts.tsv` that a kernel judged (it accepted or rejected the program).
"agree-kind" is the part of "agree" where both reject and the kinds match;
"agreement" is agree over judged. Regenerate it with:

    BPF_SELFTESTS_DIR=$PWD/build/selftests go test ./ebpf/verifier -run TestAgreement -update-agreement

## selftests

| kernel | judged | agree | agree-kind | we-accept-kernel-rejects | we-reject-kernel-accepts | not-judged | panic | timeout | agreement |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| 4.19.322 | 993 | 754 | 258 | 0 | 2 | 237 | 0 | 0 | 75.9% |
| 5.4.296 | 1632 | 1108 | 388 | 10 | 9 | 505 | 0 | 0 | 67.9% |
| 5.10.270 | 1606 | 1083 | 367 | 4 | 29 | 490 | 0 | 0 | 67.4% |
| 5.15.221 | 1684 | 1095 | 367 | 4 | 29 | 556 | 0 | 0 | 65.0% |
| 6.1.194 | 1686 | 1067 | 356 | 4 | 43 | 572 | 0 | 0 | 63.3% |
| 6.6.164 | 1701 | 1094 | 380 | 4 | 16 | 587 | 0 | 0 | 64.3% |
| 6.12.121 | 1719 | 1089 | 366 | 5 | 23 | 602 | 0 | 0 | 63.4% |
| 6.18.67 | 1719 | 1085 | 360 | 4 | 28 | 602 | 0 | 0 | 63.1% |
| 6.19.12 | 1747 | 1089 | 359 | 3 | 53 | 602 | 0 | 0 | 62.3% |
| 7.0.13 | 1746 | 1091 | 312 | 5 | 48 | 602 | 0 | 0 | 62.5% |
| 7.1.12 | 1746 | 1087 | 306 | 7 | 50 | 602 | 0 | 0 | 62.3% |
| 7.2.7 | 1747 | 1091 | 309 | 7 | 47 | 602 | 0 | 0 | 62.4% |
| 7.3.8 | 1747 | 1090 | 307 | 5 | 50 | 602 | 0 | 0 | 62.4% |
| **total** | 21473 | 13823 | 4435 | 62 | 427 | 7161 | 0 | 0 | 64.4% |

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
