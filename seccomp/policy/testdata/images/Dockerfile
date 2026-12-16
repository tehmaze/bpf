# The tools image of the group tests: the pinned Alpine base plus the few
# programs that a group's commands need (strace for @debug). It is built
# locally by the tests as bpf-grouptests-tools; the base is pinned by digest,
# the packages are those of the Alpine release's repository.
FROM alpine:3.22@sha256:49340b346798875b5592e5d420241f2f9cfba5f47e62ebb1446a1b34734e898f
RUN apk add --no-cache strace
