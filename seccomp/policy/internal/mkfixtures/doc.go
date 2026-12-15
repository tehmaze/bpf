// Command mkfixtures generates fixtures of package policy from the sources
// they are derived from. It is run by the gen.sh scripts under testdata and
// needs no network: the sources are committed in seccomp/testdata.
//
// Usage:
//
//	mkfixtures docker-default OUT.yaml   Docker's default profile, unconditional entries, in the language
//	mkfixtures baselines OUT.tsv         the source table of the internet-facing-daemon baseline
package main
