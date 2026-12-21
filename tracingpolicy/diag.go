package tracingpolicy

import (
	"fmt"
	"strings"
)

// Severity is how serious a Diagnostic is.
type Severity uint8

// Severities, from the most to the least serious.
const (
	// SeverityError makes the policy or event file unusable.
	SeverityError Severity = iota

	// SeverityWarning marks something that probably is not what the author
	// meant, or a part of the input that is ignored.
	SeverityWarning

	// SeverityInfo reports a fact about the input.
	SeverityInfo
)

// String returns "error", "warning" or "info".
func (s Severity) String() string {
	switch s {
	case SeverityError:
		return "error"
	case SeverityWarning:
		return "warning"
	default:
		return "info"
	}
}

// Pos is a place in a source file. Line and Column are 1-based; both are 0
// when the place is not known.
type Pos struct {
	File         string
	Line, Column int
}

// String formats the position as file:line:column, leaving out what is
// unknown.
func (p Pos) String() string {
	var sb strings.Builder

	sb.WriteString(p.File)

	if p.Line > 0 {
		if sb.Len() > 0 {
			sb.WriteByte(':')
		}

		fmt.Fprintf(&sb, "%d:%d", p.Line, p.Column)
	}

	return sb.String()
}

// Diagnostic codes. A code keeps its meaning across releases.
const (
	// CodeStructure is a value of the wrong type or shape, or input that
	// does not parse.
	CodeStructure = "TP1001"

	// CodeUnknownField is a field the selected Tetragon release does not
	// have.
	CodeUnknownField = "TP1002"

	// CodeEnvelope is a wrong apiVersion or kind.
	CodeEnvelope = "TP1003"

	// CodeRequired is a missing required field.
	CodeRequired = "TP1004"

	// CodeUnsupported is a part of the policy that Tetragon accepts but this
	// package does not evaluate yet, such as uprobes, LSM hooks or USDT.
	CodeUnsupported = "TP1005"

	// CodeRelease is a Tetragon release that is not supported.
	CodeRelease = "TP1006"

	// CodeArgType is an unknown argument type.
	CodeArgType = "TP1010"

	// CodeArgIndex is a filter that refers to an argument the hook does not
	// declare.
	CodeArgIndex = "TP1011"

	// CodeOperator is an unknown operator, or one that does not fit the
	// argument type or the selector.
	CodeOperator = "TP1012"

	// CodeValue is a filter value that does not parse for its operator and
	// argument type.
	CodeValue = "TP1013"

	// CodeLimit is a list longer than Tetragon accepts, such as more than
	// five selectors on a hook.
	CodeLimit = "TP1014"

	// CodeList is a reference to a list that does not exist, or a list that
	// is not valid.
	CodeList = "TP1015"

	// CodeAction is an unknown action.
	CodeAction = "TP1020"

	// CodeActionArgs is an action argument that does not fit the action, or
	// a required one that is missing.
	CodeActionArgs = "TP1021"

	// CodeOption is an unknown policy option or option value.
	CodeOption = "TP1022"

	// CodeEvent is an event that cannot be read.
	CodeEvent = "TP1030"
)

// Diagnostic is one problem found in a policy or event file.
type Diagnostic struct {
	// Code is one of the Code constants.
	Code string

	// Severity says whether the input is still usable.
	Severity Severity

	// Pos is where the problem is.
	Pos Pos

	// Path is the YAML path of the node, such as
	// "spec.kprobes[0].selectors[1].matchArgs[0].operator".
	Path string

	// Message says what is wrong, and where it helps, what to write instead.
	Message string
}

// String formats the diagnostic as "pos: severity CODE: path: message".
func (d Diagnostic) String() string {
	var sb strings.Builder

	if p := d.Pos.String(); p != "" {
		sb.WriteString(p)
		sb.WriteString(": ")
	}

	fmt.Fprintf(&sb, "%s %s: ", d.Severity, d.Code)

	if d.Path != "" {
		sb.WriteString(d.Path)
		sb.WriteString(": ")
	}

	sb.WriteString(d.Message)

	return sb.String()
}

// Diagnostics is a list of diagnostics. As an error it holds at least one
// of severity error.
type Diagnostics []Diagnostic

// Error joins the diagnostics, one per line.
func (ds Diagnostics) Error() string {
	lines := make([]string, len(ds))
	for i, d := range ds {
		lines[i] = d.String()
	}

	return strings.Join(lines, "\n")
}

// HasErrors reports whether any diagnostic has severity error.
func (ds Diagnostics) HasErrors() bool {
	for _, d := range ds {
		if d.Severity == SeverityError {
			return true
		}
	}

	return false
}
