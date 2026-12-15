package seccomp

// MoreRestrictive orders actions the way a [Policy] resolves rules that
// match the same call: by class (kill process first, allow last) and, within
// a class, by the smaller full value, so that ERRNO(1) comes before
// ERRNO(13). It returns a negative number if a is the more restrictive of
// the two, a positive number if b is, and 0 if they are equal. Encoders for
// formats that decide by position, not by restriction, sort rules with it.
func MoreRestrictive(a, b Action) int { return moreRestrictive(a, b) }
