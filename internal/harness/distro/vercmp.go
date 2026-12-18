package distro

// CompareRPM compares two version or release strings the way rpm does
// (rpmvercmp): runs of digits compare as numbers and beat letters, runs of
// letters compare as text, other characters only separate, "~" sorts before
// everything including the end of the string, and "^" sorts after the end
// but before anything else. It returns -1, 0 or +1.
func CompareRPM(a, b string) int {
	for a != "" || b != "" {
		a, b = trimSep(a), trimSep(b)
		// Tilde sorts before anything, even the end of the string.
		ta, tb := startsWith(a, '~'), startsWith(b, '~')
		if ta || tb {
			switch {
			case !ta:
				return 1
			case !tb:
				return -1
			}
			a, b = a[1:], b[1:]
			continue
		}
		// Caret sorts after the end of the string but before anything else.
		ca, cb := startsWith(a, '^'), startsWith(b, '^')
		if ca || cb {
			switch {
			case a == "":
				return -1
			case b == "":
				return 1
			case !ca:
				return 1
			case !cb:
				return -1
			}
			a, b = a[1:], b[1:]
			continue
		}
		if a == "" || b == "" {
			break
		}
		isNum := isDigit(a[0])
		sa, ra := segment(a, isNum)
		sb, rb := segment(b, isNum)
		a, b = ra, rb
		if sb == "" {
			// The segments are of different kinds: numbers are newer.
			if isNum {
				return 1
			}
			return -1
		}
		if isNum {
			sa, sb = trimZeros(sa), trimZeros(sb)
			if len(sa) != len(sb) {
				return cmpInt(len(sa), len(sb))
			}
		}
		if sa != sb {
			if sa < sb {
				return -1
			}
			return 1
		}
	}
	switch {
	case a == "" && b == "":
		return 0
	case a == "":
		return -1
	}
	return 1
}

func startsWith(s string, c byte) bool { return s != "" && s[0] == c }

func isDigit(c byte) bool { return c >= '0' && c <= '9' }

func isAlpha(c byte) bool { return c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' }

// trimSep drops leading characters that are neither alphanumeric nor "~" or "^".
func trimSep(s string) string {
	for s != "" && !isDigit(s[0]) && !isAlpha(s[0]) && s[0] != '~' && s[0] != '^' {
		s = s[1:]
	}
	return s
}

// segment splits off the leading run of digits or letters.
func segment(s string, num bool) (seg, rest string) {
	n := 0
	for n < len(s) && (num && isDigit(s[n]) || !num && isAlpha(s[n])) {
		n++
	}
	return s[:n], s[n:]
}

func trimZeros(s string) string {
	for len(s) > 1 && s[0] == '0' {
		s = s[1:]
	}
	return s
}

func cmpInt(a, b int) int {
	if a < b {
		return -1
	}
	return 1
}
