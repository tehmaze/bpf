package tetragon

import (
	"fmt"
	"strconv"
	"strings"
)

// Limits of Tetragon's string filters, in bytes.
const (
	// maxPrefixValue is the longest Prefix value; the argument is cut to
	// maxPrefixArg before the lookup.
	maxPrefixValue = 256
	maxPrefixArg   = 255

	// maxPostfixValue is the longest Postfix value on kernels with large
	// BPF programs.
	maxPostfixValue = 127

	// maxEqualValue is the longest argument an Equal filter compares.
	maxEqualValue = 4094

	// maxSubStringValue is the limit on a SubString value, exclusive.
	maxSubStringValue = 100
)

// strClass says how a text argument is read.
type strClass uint8

const (
	// strString is type string (and its aliases): trailing NULs of Equal and
	// Postfix values are trimmed.
	strString strClass = iota

	// strBuf is char_buf and the other byte buffers: only Equal keeps NULs.
	strBuf

	// strPath is a file or path: an empty path fails every operator.
	strPath
)

// strPlan is a compiled string filter.
type strPlan struct {
	op    Operator
	class strClass
	vals  []string

	// fileTypes are the inode types of FileType and NotFileType.
	fileTypes []byte
}

// fileTypeChars maps the names of FileType values to the first character of
// an ls-style mode string.
var fileTypeChars = map[string]byte{
	"sock": 's', "socket": 's', "lnk": 'l', "link": 'l', "reg": '-',
	"regular": '-', "blk": 'b', "block": 'b', "dir": 'd', "chr": 'c',
	"char": 'c', "fifo": 'p', "pipe": 'p',
}

func compileStr(c strClass, op Operator, values []string, release Release) (*strPlan, error) {
	sp := &strPlan{op: op, class: c}

	if op == OpFileType || op == OpNotFileType {
		for _, v := range values {
			ch, ok := fileTypeChars[strings.ToLower(v)]
			if !ok {
				return nil, fmt.Errorf("value %q is not a file type", v)
			}

			sp.fileTypes = append(sp.fileTypes, ch)
		}

		sp.vals = values

		return sp, nil
	}

	for _, v := range values {
		switch op {
		case OpEqual, OpNotEqual:
			if c == strString {
				v = strings.TrimRight(v, "\x00")
			}

			if len(v) > maxEqualValue {
				return nil, fmt.Errorf("value of %d bytes is longer than the %d bytes Equal compares", len(v), maxEqualValue)
			}
		case OpPrefix, OpNotPrefix:
			if len(v) > maxPrefixValue {
				return nil, fmt.Errorf("value of %d bytes is longer than the %d bytes Prefix accepts", len(v), maxPrefixValue)
			}
		case OpPostfix, OpNotPostfix:
			if c != strBuf {
				v = strings.TrimRight(v, "\x00")
			}

			if len(v) > maxPostfixValue {
				return nil, fmt.Errorf("value of %d bytes is longer than the %d bytes Postfix accepts", len(v), maxPostfixValue)
			}

			if v == "" && release != ReleasePrevious {
				return nil, fmt.Errorf("an empty Postfix value is an error in Tetragon %s", ReleaseLatest)
			}
		case OpSubString, OpSubStringIgnCase:
			if len(v) >= maxSubStringValue {
				return nil, fmt.Errorf("value of %d bytes is not shorter than %d bytes", len(v), maxSubStringValue)
			}
		default:
			return nil, fmt.Errorf("operator %s does not apply to a string argument", op)
		}

		sp.vals = append(sp.vals, v)
	}

	return sp, nil
}

// match applies the filter to s. A path filter that meets an empty path is
// false whatever the operator. truncated says that the argument was cut
// before the comparison.
func (sp *strPlan) match(s string, mode string) (ok bool, idx int, note string) {
	if sp.class == strPath && s == "" {
		return false, -1, "an empty path fails every file filter, negations included"
	}

	switch sp.op {
	case OpFileType, OpNotFileType:
		return sp.matchFileType(mode)
	case OpEqual:
		if len(s) > maxEqualValue {
			return false, -1, fmt.Sprintf("argument of %d bytes is longer than the %d bytes Equal compares", len(s), maxEqualValue)
		}

		return indexOf(sp.vals, func(v string) bool { return s == v })
	case OpNotEqual:
		if len(s) > maxEqualValue {
			return false, -1, fmt.Sprintf("argument of %d bytes is longer than the %d bytes Equal compares", len(s), maxEqualValue)
		}

		ok, _, _ = indexOf(sp.vals, func(v string) bool { return s == v })

		return !ok, -1, ""
	case OpPrefix, OpNotPrefix:
		if len(s) > maxPrefixArg {
			note = fmt.Sprintf("argument cut to %d bytes before the Prefix lookup", maxPrefixArg)
			s = s[:maxPrefixArg]
		}

		ok, idx, _ = indexOf(sp.vals, func(v string) bool { return v != "" && strings.HasPrefix(s, v) })
		if s == "" {
			ok = false
		}

		if sp.op == OpNotPrefix {
			return !ok, -1, note
		}

		return ok, idx, note
	case OpPostfix, OpNotPostfix:
		ok, idx, _ = indexOf(sp.vals, func(v string) bool { return v != "" && strings.HasSuffix(s, v) })
		if s == "" {
			ok = false
		}

		if sp.op == OpNotPostfix {
			return !ok, -1, ""
		}

		return ok, idx, ""
	case OpSubString:
		return onKernel(subStringNote)(indexOf(sp.vals, func(v string) bool { return strings.Contains(s, v) }))
	default: // SubStringIgnCase
		ls := strings.ToLower(s)

		return onKernel(subStringIgnCaseNote)(indexOf(sp.vals, func(v string) bool { return strings.Contains(ls, strings.ToLower(v)) }))
	}
}

// The notes of a substring filter that matched. Tetragon guards the call of the
// kernel function, so the policy loads without it and the filter is false.
const (
	subStringNote        = "SubString never matches on a kernel without the function bpf_strnstr, which mainline has since 6.17"
	subStringIgnCaseNote = "SubStringIgnCase never matches on a kernel without the function bpf_strncasestr, which mainline has since 6.19"
)

// onKernel adds note to a filter that matched.
func onKernel(note string) func(bool, int, string) (bool, int, string) {
	return func(ok bool, idx int, why string) (bool, int, string) {
		if ok {
			why = note
		}

		return ok, idx, why
	}
}

func (sp *strPlan) matchFileType(mode string) (bool, int, string) {
	if mode == "" {
		return false, -1, "the event has no file mode, so the file type is unknown"
	}

	idx := -1

	for i, c := range sp.fileTypes {
		if mode[0] == c {
			idx = i

			break
		}
	}

	if sp.op == OpNotFileType {
		return idx < 0, -1, ""
	}

	return idx >= 0, idx, ""
}

func indexOf(vals []string, f func(string) bool) (bool, int, string) {
	for i, v := range vals {
		if f(v) {
			return true, i, ""
		}
	}

	return false, -1, ""
}

// textOf returns the text of a value, and false when it has none.
func textOf(v *Value) (string, bool) {
	switch v.Kind {
	case ValueString, ValuePath:
		return v.Str, true
	case ValueBytes:
		return string(v.Bytes), true
	}

	return "", false
}

// fmtText shows s for people, cut when long.
func fmtText(s string) string {
	const limit = 120

	if len(s) > limit {
		return strconv.Quote(s[:limit]) + fmt.Sprintf("... (%d bytes)", len(s))
	}

	return strconv.Quote(s)
}
