package main

import (
	"fmt"
	"strings"
)

// diffContext is the number of unchanged lines around a change.
const diffContext = 3

// unifiedDiff returns the unified diff that turns a into b, the two versions
// of the file name, or "" when they are equal.
func unifiedDiff(name string, a, b []byte) string {
	if string(a) == string(b) {
		return ""
	}

	x := strings.SplitAfter(string(a), "\n")
	y := strings.SplitAfter(string(b), "\n")

	if x[len(x)-1] == "" {
		x = x[:len(x)-1]
	}

	if y[len(y)-1] == "" {
		y = y[:len(y)-1]
	}

	// common[i][j] is the length of the longest common subsequence of x[i:]
	// and y[j:].
	common := make([][]int, len(x)+1)
	for i := range common {
		common[i] = make([]int, len(y)+1)
	}

	for i := len(x) - 1; i >= 0; i-- {
		for j := len(y) - 1; j >= 0; j-- {
			if x[i] == y[j] {
				common[i][j] = common[i+1][j+1] + 1
			} else {
				common[i][j] = max(common[i+1][j], common[i][j+1])
			}
		}
	}

	type op struct {
		kind byte
		line string
		i, j int // the lines of x and y before this one
	}

	var ops []op

	for i, j := 0, 0; i < len(x) || j < len(y); {
		switch {
		case i < len(x) && j < len(y) && x[i] == y[j]:
			ops = append(ops, op{' ', x[i], i, j})
			i++
			j++
		case i < len(x) && (j == len(y) || common[i+1][j] >= common[i][j+1]):
			ops = append(ops, op{'-', x[i], i, j})
			i++
		default:
			ops = append(ops, op{'+', y[j], i, j})
			j++
		}
	}

	var out strings.Builder

	fmt.Fprintf(&out, "--- %s\n+++ %s (formatted)\n", name, name)

	for k := 0; k < len(ops); {
		if ops[k].kind == ' ' {
			k++

			continue
		}

		// A hunk runs to the last change that is close to the one before.
		start, last := max(k-diffContext, 0), k

		for n := k + 1; n < len(ops) && n-last <= 2*diffContext+1; n++ {
			if ops[n].kind != ' ' {
				last = n
			}
		}

		end := min(last+diffContext+1, len(ops))
		olds, news := 0, 0

		for _, o := range ops[start:end] {
			if o.kind != '+' {
				olds++
			}

			if o.kind != '-' {
				news++
			}
		}

		line := func(before, n int) int {
			if n == 0 {
				return before
			}

			return before + 1
		}

		fmt.Fprintf(&out, "@@ -%d,%d +%d,%d @@\n", line(ops[start].i, olds), olds, line(ops[start].j, news), news)

		for _, o := range ops[start:end] {
			out.WriteByte(o.kind)
			out.WriteString(o.line)

			if !strings.HasSuffix(o.line, "\n") {
				out.WriteString("\n\\ No newline at end of file\n")
			}
		}

		k = end
	}

	return out.String()
}
