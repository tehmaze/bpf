package symbols

import (
	"bufio"
	"bytes"
	"slices"
	"strings"
)

// names reads raw line by line, maps each non-blank line through pick and
// returns the results sorted and without duplicates.
func names(raw []byte, pick func(line string) string) ([]string, error) {
	var out []string

	sc := bufio.NewScanner(bytes.NewReader(raw))
	sc.Buffer(make([]byte, 0, 64<<10), 1<<20)

	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" {
			continue
		}

		if n := pick(line); n != "" {
			out = append(out, n)
		}
	}

	if err := sc.Err(); err != nil {
		return nil, err
	}

	slices.Sort(out)

	return slices.Compact(out), nil
}

// filterFunction takes the symbol of an available_filter_functions line. A
// line is "name" or, for a module function, "name [module]".
func filterFunction(line string) string {
	f := strings.Fields(line)
	if len(f) == 0 {
		return ""
	}

	return f[0]
}

// filterModule takes the module of an available_filter_functions line, or ""
// for a function that is built into the kernel.
func filterModule(line string) string {
	f := strings.Fields(line)
	if len(f) < 2 {
		return ""
	}

	m, ok := strings.CutPrefix(f[len(f)-1], "[")
	if !ok {
		return ""
	}

	m, ok = strings.CutSuffix(m, "]")
	if !ok {
		return ""
	}

	return m
}

// event keeps an available_events line, "subsystem:event", as it is.
func event(line string) string { return line }

// injectable takes the function name of an error_injection/list line. The
// kernel has printed two layouts: "addr<TAB>name<TAB>type" on older kernels
// and "name" with an optional flag after it on newer ones. A first field that
// is a hexadecimal address of at least eight digits, with or without 0x,
// followed by a second field, marks the first layout; the name is then the
// second field. Otherwise the name is the first field.
func injectable(line string) string {
	f := strings.Fields(line)
	if len(f) == 0 {
		return ""
	}

	if len(f) >= 2 && isAddress(f[0]) {
		return f[1]
	}

	return f[0]
}

func isAddress(s string) bool {
	s = strings.TrimPrefix(strings.TrimPrefix(s, "0x"), "0X")
	if len(s) < 8 {
		return false
	}

	for _, c := range s {
		if !strings.ContainsRune("0123456789abcdefABCDEF", c) {
			return false
		}
	}

	return true
}

// blacklist takes the symbol of a kprobes/blacklist line, "start-end symbol",
// where the addresses are hexadecimal. The symbol may carry a "+offset/size"
// suffix, and a module symbol a trailing "[module]". A line without a symbol
// gives "".
func blacklist(line string) string {
	f := strings.Fields(line)
	if len(f) < 2 {
		return ""
	}

	sym, _, _ := strings.Cut(f[1], "+")

	return sym
}
