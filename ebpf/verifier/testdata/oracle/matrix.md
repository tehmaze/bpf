# Verifier agreement matrix

How often `ebpf/verifier` gives the verdict of the Linux verifier, on the cases of
`verdicts.tsv` that a kernel judged (it accepted or rejected the program).
"agree-kind" is the part of "agree" where both reject and the kinds match;
"agreement" is agree over judged. Regenerate it with:

    BPF_SELFTESTS_DIR=$PWD/build/selftests go test ./ebpf/verifier -run TestAgreement -update-agreement

## selftests

| kernel | judged | agree | agree-kind | we-accept-kernel-rejects | we-reject-kernel-accepts | not-judged | panic | timeout | agreement |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| 4.19.322 | 993 | 892 | 281 | 23 | 6 | 71 | 0 | 1 | 89.8% |
| 5.4.296 | 1632 | 1308 | 370 | 102 | 13 | 208 | 0 | 1 | 80.1% |
| 5.10.270 | 1606 | 1252 | 368 | 88 | 43 | 222 | 0 | 1 | 78.0% |
| 5.15.221 | 1684 | 1289 | 377 | 94 | 50 | 250 | 0 | 1 | 76.5% |
| 6.1.194 | 1686 | 1218 | 363 | 94 | 67 | 306 | 0 | 1 | 72.2% |
| 6.6.164 | 1701 | 1260 | 393 | 81 | 41 | 318 | 0 | 1 | 74.1% |
| 6.12.121 | 1719 | 1246 | 375 | 86 | 65 | 321 | 0 | 1 | 72.5% |
| 6.18.67 | 1719 | 1234 | 371 | 79 | 80 | 325 | 0 | 1 | 71.8% |
| 6.19.12 | 1747 | 1247 | 370 | 78 | 96 | 325 | 0 | 1 | 71.4% |
| 7.0.13 | 1746 | 1230 | 342 | 60 | 130 | 325 | 0 | 1 | 70.4% |
| 7.1.12 | 1746 | 1223 | 319 | 59 | 138 | 325 | 0 | 1 | 70.0% |
| 7.2.7 | 1747 | 1227 | 322 | 61 | 133 | 325 | 0 | 1 | 70.2% |
| 7.3.8 | 1747 | 1226 | 240 | 59 | 136 | 325 | 0 | 1 | 70.2% |
| **total** | 21473 | 15852 | 4491 | 964 | 998 | 3646 | 0 | 13 | 73.8% |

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
| 7.3.8 | 47 | 47 | 8 | 0 | 0 | 0 | 0 | 0 | 100.0% |
| **total** | 611 | 611 | 538 | 0 | 0 | 0 | 0 | 0 | 100.0% |
