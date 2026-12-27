package policy

import (
	"fmt"
	"strings"
)

// Severity is how serious a Diagnostic is.
type Severity uint8

// Severities, from the most to the least serious.
const (
	// SeverityError stops compilation.
	SeverityError Severity = iota

	// SeverityWarning marks something that probably is not what the author
	// meant.
	SeverityWarning

	// SeverityInfo reports a fact about the policy or about an output.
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
// when the diagnostic belongs to no node.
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

// Diagnostic codes. They are stable: a code keeps its meaning across
// releases.
const (
	// CodeStructure is a structural problem: a value of the wrong type or
	// shape.
	CodeStructure = "SP1001"

	// CodeUnknownField is a field the language does not have.
	CodeUnknownField = "SP1002"

	// CodeEnvelope is a wrong apiVersion or kind.
	CodeEnvelope = "SP1003"

	// CodeRequired is a missing required field.
	CodeRequired = "SP1004"

	// CodeName is an invalid or duplicate name.
	CodeName = "SP1005"

	// CodeUnsupported is a feature the language has but this release does
	// not support yet.
	CodeUnsupported = "SP1006"

	// CodeUnknownSyscall is a syscall name no target architecture has.
	CodeUnknownSyscall = "SP1010"

	// CodeUnknownGroup is a reference to a group that does not exist.
	CodeUnknownGroup = "SP1011"

	// CodeGroupCycle is a group that contains itself.
	CodeGroupCycle = "SP1012"

	// CodeGroupName is a user group with an unusable name, such as one that
	// shadows a built-in group.
	CodeGroupName = "SP1013"

	// CodeSelector is a selector that is not valid, or a selector list that
	// does not start with an inclusion.
	CodeSelector = "SP1014"

	// CodeAction is an unknown action.
	CodeAction = "SP1020"

	// CodeErrno is an errno that is unknown or out of range.
	CodeErrno = "SP1021"

	// CodeActionArgs is an arg* field that does not fit the action, or a
	// required one that is missing.
	CodeActionArgs = "SP1022"

	// CodeArch is an unknown architecture.
	CodeArch = "SP1023"

	// CodeKernel is a target kernel that does not resolve: a version that
	// does not parse, an unknown profile, or both a version and a profile.
	CodeKernel = "SP1024"

	// CodeKernelAction is an action the target kernel does not have.
	CodeKernelAction = "SP1025"

	// CodeSystemdRelease is a systemd release without a group table.
	CodeSystemdRelease = "SP1026"

	// CodeArgsIndex is an argument index that is out of range or beyond the
	// arguments of the call.
	CodeArgsIndex = "SP1050"

	// CodeArgsOperator is an unknown matchArgs operator, or a values or mask
	// field that does not fit it.
	CodeArgsOperator = "SP1051"

	// CodeArgsValue is a value that is not a number or constant, does not
	// fit the argument, or is a malformed range.
	CodeArgsValue = "SP1052"

	// CodeArgsWidth is a width other than 32 and 64.
	CodeArgsWidth = "SP1053"

	// CodeArgsTooMany is a rule whose conditions lower to more rules than
	// the limit allows.
	CodeArgsTooMany = "SP1054"

	// CodeMultiplexed is a conditional rule on a call that i386 routes
	// through socketcall or ipc, for a target that includes i386.
	CodeMultiplexed = "SP1055"

	// CodeExtends is an entry of spec.extends that names no usable policy:
	// neither or both of builtin and path, an unknown baseline, a file that
	// does not parse or holds more than one policy.
	CodeExtends = "SP1060"

	// CodeLayerCycle is a policy that extends itself, directly or through
	// other layers.
	CodeLayerCycle = "SP1061"

	// CodeLayerArches is a layer whose target.architectures differ from
	// those of the policy that extends it.
	CodeLayerArches = "SP1062"

	// CodeDropNoEffect is a drop of calls on which the layer already
	// allows everything.
	CodeDropNoEffect = "SP1063"

	// CodeDigest is a digest that is malformed or does not match the
	// content of the layer.
	CodeDigest = "SP1064"

	// CodeTetragon is a Tetragon spelling this language does not use.
	CodeTetragon = "SP1030"

	// CodeRuntime is an invalid runtime pass-through field.
	CodeRuntime = "SP1031"

	// CodeSystemdUnrepresentable is a rule, or a setting of the policy,
	// that a systemd drop-in cannot express.
	CodeSystemdUnrepresentable = "SP1040"

	// CodeNeverWins is a rule that can never change a verdict.
	CodeNeverWins = "SP2001"

	// CodeSystemdUnpinned is an @systemd: group without
	// spec.groupVersions.systemd.
	CodeSystemdUnpinned = "SP2002"

	// CodeErrnoZero is argError 0, which makes the call succeed without
	// running.
	CodeErrnoZero = "SP2003"

	// CodeNotifyListener is Notify without runtime.listenerPath.
	CodeNotifyListener = "SP2004"

	// CodeBadArchKillThread is badArchAction KillThread. Compiled.BPFDiags
	// reports it, for raw BPF output only.
	CodeBadArchKillThread = "SP2005"

	// CodeAbsentAtKernel is a syscall name that no target architecture has
	// at the target kernel.
	CodeAbsentAtKernel = "SP2006"

	// CodeTarget reports the effective target.
	CodeTarget = "SP2007"

	// CodeUnknownSyscallsInfo says OCI output leaves
	// unknownSyscallsArgError to the runtime.
	CodeUnknownSyscallsInfo = "SP2008"

	// CodeDowngrade reports an action replaced for the target kernel.
	CodeDowngrade = "SP2009"

	// CodeLossy reports a rule that Lossy: Strict replaced by a stricter
	// verdict in a systemd drop-in.
	CodeLossy = "SP2010"

	// CodeWidthBypass is a deny rule that compares more of an argument than
	// the kernel reads, so that bits the kernel ignores get past it.
	CodeWidthBypass = "SP2020"

	// CodeWidthNarrow is a width of 32 on an argument the kernel reads in
	// full.
	CodeWidthNarrow = "SP2021"

	// CodeWidthUnknown is an argument of a call whose declared width is not
	// in the table.
	CodeWidthUnknown = "SP2022"

	// CodeSystemdDirective reports rules that a systemd drop-in writes as
	// one of the directives RestrictAddressFamilies=, RestrictNamespaces=,
	// LockPersonality=, MemoryDenyWriteExecute=, RestrictSUIDSGID= or
	// RestrictRealtime=.
	CodeSystemdDirective = "SP2023"

	// CodeLayerConflict is a rule of a policy whose verdict loses to a more
	// restrictive one of a layer on some of its calls.
	CodeLayerConflict = "SP2030"

	// CodeDrop reports a drop: the layer abstains on those calls.
	CodeDrop = "SP2031"

	// CodeLayerDigest reports the content hash of a built-in layer.
	CodeLayerDigest = "SP2032"

	// CodeDigestAlgorithm is a digest pin whose algorithm this release does
	// not know; the pin is checked with its other digests.
	CodeDigestAlgorithm = "SP2033"

	// CodeSystemdNative reports rules left out of a systemd drop-in because
	// they are for architectures the machine of the unit does not run.
	CodeSystemdNative = "SP2011"

	// CodeUnknownSyscallsAllowed is a default action that allows without
	// unknownSyscallsArgError: OCI, Docker and systemd output passes the
	// system calls that the tables do not know.
	CodeUnknownSyscallsAllowed = "SP2012"

	// CodeLibseccompDrop is a rule name that the libseccomp of the target
	// profile cannot resolve.
	CodeLibseccompDrop = "SP2013"
)

// Diagnostic is one finding about a policy file.
type Diagnostic struct {
	// Pos is where the finding is.
	Pos Pos

	// Severity is how serious it is.
	Severity Severity

	// Code is the stable code, such as "SP1010".
	Code string

	// Rule is the name of the rule it is about, if any.
	Rule string

	// Msg says what is wrong.
	Msg string
}

// String formats the diagnostic as
// "file:line:column: severity CODE: message (rule NAME)".
func (d Diagnostic) String() string {
	var sb strings.Builder

	if pos := d.Pos.String(); pos != "" {
		sb.WriteString(pos)
		sb.WriteString(": ")
	}

	fmt.Fprintf(&sb, "%s %s: %s", d.Severity, d.Code, d.Msg)

	if d.Rule != "" {
		fmt.Fprintf(&sb, " (rule %s)", d.Rule)
	}

	return sb.String()
}

// Diagnostics is a list of findings. A non-empty list with at least one
// error is also an error value, see Err.
type Diagnostics []Diagnostic

// Errors returns the diagnostics of severity error.
func (ds Diagnostics) Errors() Diagnostics { return ds.filter(SeverityError) }

// HasErrors reports whether any diagnostic is an error.
func (ds Diagnostics) HasErrors() bool {
	for _, d := range ds {
		if d.Severity == SeverityError {
			return true
		}
	}

	return false
}

func (ds Diagnostics) filter(s Severity) Diagnostics {
	var out Diagnostics

	for _, d := range ds {
		if d.Severity == s {
			out = append(out, d)
		}
	}

	return out
}

// String formats one diagnostic per line.
func (ds Diagnostics) String() string {
	var sb strings.Builder

	for _, d := range ds {
		sb.WriteString(d.String())
		sb.WriteByte('\n')
	}

	return sb.String()
}

// Error lists the errors in ds, one per line.
func (ds Diagnostics) Error() string {
	return strings.TrimSuffix(ds.Errors().String(), "\n")
}

// Err returns ds as an error if it holds at least one error, and nil
// otherwise.
func (ds Diagnostics) Err() error {
	if ds.HasErrors() {
		return ds
	}

	return nil
}
