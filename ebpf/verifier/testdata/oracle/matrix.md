# Verifier agreement matrix

How often `ebpf/verifier` gives the verdict of the Linux verifier, on the cases of
`verdicts.tsv` that a kernel judged (it accepted or rejected the program).
"agree-kind" is the part of "agree" where both reject and the kinds match;
"agreement" is agree over judged. Regenerate it with:

    BPF_SELFTESTS_DIR=$PWD/build/selftests go test ./ebpf/verifier -run TestAgreement -update-agreement

## selftests

| kernel | judged | agree | agree-kind | we-accept-kernel-rejects | we-reject-kernel-accepts | not-judged | panic | timeout | agreement |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| 4.19.322 | 993 | 0 | 0 | 0 | 0 | 993 | 0 | 0 | 0.0% |
| 5.4.296 | 1632 | 0 | 0 | 0 | 0 | 1632 | 0 | 0 | 0.0% |
| 5.10.270 | 1606 | 0 | 0 | 0 | 0 | 1606 | 0 | 0 | 0.0% |
| 5.15.221 | 1684 | 0 | 0 | 0 | 0 | 1684 | 0 | 0 | 0.0% |
| 6.1.194 | 1686 | 0 | 0 | 0 | 0 | 1686 | 0 | 0 | 0.0% |
| 6.6.164 | 1701 | 0 | 0 | 0 | 0 | 1701 | 0 | 0 | 0.0% |
| 6.12.121 | 1719 | 0 | 0 | 0 | 0 | 1719 | 0 | 0 | 0.0% |
| 6.18.67 | 1719 | 0 | 0 | 0 | 0 | 1719 | 0 | 0 | 0.0% |
| 6.19.12 | 1747 | 0 | 0 | 0 | 0 | 1747 | 0 | 0 | 0.0% |
| 7.0.13 | 1746 | 0 | 0 | 0 | 0 | 1746 | 0 | 0 | 0.0% |
| 7.1.12 | 1746 | 0 | 0 | 0 | 0 | 1746 | 0 | 0 | 0.0% |
| 7.2.7 | 1747 | 0 | 0 | 0 | 0 | 1747 | 0 | 0 | 0.0% |
| 7.3.8 | 1747 | 0 | 0 | 0 | 0 | 1747 | 0 | 0 | 0.0% |
| **total** | 21473 | 0 | 0 | 0 | 0 | 21473 | 0 | 0 | 0.0% |

## verifier-clang

| kernel | judged | agree | agree-kind | we-accept-kernel-rejects | we-reject-kernel-accepts | not-judged | panic | timeout | agreement |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| 4.19.322 | 47 | 0 | 0 | 0 | 0 | 47 | 0 | 0 | 0.0% |
| 5.4.296 | 47 | 0 | 0 | 0 | 0 | 47 | 0 | 0 | 0.0% |
| 5.10.270 | 47 | 0 | 0 | 0 | 0 | 47 | 0 | 0 | 0.0% |
| 5.15.221 | 47 | 0 | 0 | 0 | 0 | 47 | 0 | 0 | 0.0% |
| 6.1.194 | 47 | 0 | 0 | 0 | 0 | 47 | 0 | 0 | 0.0% |
| 6.6.164 | 47 | 0 | 0 | 0 | 0 | 47 | 0 | 0 | 0.0% |
| 6.12.121 | 47 | 0 | 0 | 0 | 0 | 47 | 0 | 0 | 0.0% |
| 6.18.67 | 47 | 0 | 0 | 0 | 0 | 47 | 0 | 0 | 0.0% |
| 6.19.12 | 47 | 0 | 0 | 0 | 0 | 47 | 0 | 0 | 0.0% |
| 7.0.13 | 47 | 0 | 0 | 0 | 0 | 47 | 0 | 0 | 0.0% |
| 7.1.12 | 47 | 0 | 0 | 0 | 0 | 47 | 0 | 0 | 0.0% |
| 7.2.7 | 47 | 0 | 0 | 0 | 0 | 47 | 0 | 0 | 0.0% |
| 7.3.8 | 47 | 0 | 0 | 0 | 0 | 47 | 0 | 0 | 0.0% |
| **total** | 611 | 0 | 0 | 0 | 0 | 611 | 0 | 0 | 0.0% |
