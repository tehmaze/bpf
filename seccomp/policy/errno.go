package policy

import (
	"fmt"
	"sort"
	"strconv"
	"strings"
)

// maxErrno is the largest errno the kernel passes on: it clamps the data of
// SECCOMP_RET_ERRNO to MAX_ERRNO.
const maxErrno = 4095

// errnoNames returns the names of the errno table in number order, aliases
// after the name they share a number with.
func errnoNames() []string {
	names := sortedKeys(errnoTable)

	sort.SliceStable(names, func(i, j int) bool {
		a, b := errnoTable[names[i]], errnoTable[names[j]]
		if a != b {
			return a < b
		}

		return names[i] < names[j]
	})

	return names
}

// ParseErrno reads an errno as written in argError: a name such as EPERM,
// a number in 1..4095, or the negative of one (Tetragon writes -1 for EPERM).
// Zero is accepted only with allowZero, since it makes the call succeed
// without running.
func ParseErrno(s string, allowZero bool) (uint16, error) {
	s = strings.TrimSpace(s)

	if v, ok := errnoTable[s]; ok {
		return v, nil
	}

	n, err := strconv.ParseInt(s, 0, 32)
	if err != nil {
		if hint := closest(errnoNames(), s); hint != "" {
			return 0, fmt.Errorf("unknown errno %q (did you mean %s?)", s, hint)
		}

		return 0, fmt.Errorf("unknown errno %q", s)
	}

	if n < 0 {
		n = -n
	}

	switch {
	case n == 0 && !allowZero:
		return 0, fmt.Errorf("errno 0 makes the call succeed with return value 0 without running it; set allowZero: true if that is what you want")
	case n > maxErrno:
		return 0, fmt.Errorf("errno %d is out of range 1..%d", n, maxErrno)
	}

	return uint16(n), nil
}

// ErrnoName returns the canonical name of errno n, or "" if the table has
// none. For numbers with aliases it is the name that comes first in the
// header (EAGAIN, not EWOULDBLOCK).
func ErrnoName(n uint16) string {
	for _, name := range errnoNames() {
		if errnoTable[name] == n {
			return name
		}
	}

	return ""
}

// closest returns the candidate nearest to s by edit distance, or "" if none
// is near enough to be a likely typo.
func closest(candidates []string, s string) string {
	best, bestDist := "", 3

	for _, c := range candidates {
		d := editDistance(c, s)
		if d < bestDist || (d == bestDist && best != "" && len(c) < len(best)) {
			best, bestDist = c, d
		}
	}

	if best == "" || bestDist > 2 || bestDist > len(s)/2 {
		return ""
	}

	return best
}

// editDistance is the Levenshtein distance of a and b.
func editDistance(a, b string) int {
	prev := make([]int, len(b)+1)
	cur := make([]int, len(b)+1)

	for j := range prev {
		prev[j] = j
	}

	for i := 1; i <= len(a); i++ {
		cur[0] = i

		for j := 1; j <= len(b); j++ {
			cost := 1
			if a[i-1] == b[j-1] {
				cost = 0
			}

			cur[j] = min(prev[j]+1, cur[j-1]+1, prev[j-1]+cost)
		}

		prev, cur = cur, prev
	}

	return prev[len(b)]
}
