package main

import "fmt"

// tags lists every mainline tag the tables look at, oldest first: v4.19,
// v4.20, v5.0 to v5.19, v6.0 to v6.19 and v7.0 to v7.3.
func tags() []string {
	ts := []string{"v4.19", "v4.20"}
	for i := 0; i <= 19; i++ {
		ts = append(ts, fmt.Sprintf("v5.%d", i))
	}
	for i := 0; i <= 19; i++ {
		ts = append(ts, fmt.Sprintf("v6.%d", i))
	}
	for i := 0; i <= 3; i++ {
		ts = append(ts, fmt.Sprintf("v7.%d", i))
	}
	return ts
}

// newest is the last tag of tags.
const newest = "v7.3"

// verifierTags are the tags whose kernel/bpf/verifier.c is read, for the
// features that have no uapi constant: v4.19 and v6.5 bracket the cpu v4
// additions of v6.6, and the rest are the releases since then. gen.sh fetches
// verifier.c at every tag, for the limits as well.
func verifierTags() []string {
	ts := []string{"v4.19", "v6.5", "v6.6"}
	for i := 7; i <= 19; i++ {
		ts = append(ts, fmt.Sprintf("v6.%d", i))
	}
	for i := 0; i <= 3; i++ {
		ts = append(ts, fmt.Sprintf("v7.%d", i))
	}
	return ts
}
