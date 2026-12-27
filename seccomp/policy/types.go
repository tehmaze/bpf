package policy

// APIVersion is the apiVersion of the documents this package reads.
const APIVersion = "seccomp.maze.io/v1alpha1"

// Kind is the kind of the documents this package reads.
const Kind = "SeccompPolicy"

// File is a policy file: one or more documents separated by "---".
type File struct {
	// Path is the name the file was read from, used in diagnostics. It is
	// empty for Parse without ParseOptions.Filename.
	Path string

	// Documents are the policies of the file in order.
	Documents []*Document

	// Diags are the problems Parse found in the structure of the file, such
	// as an unknown field or a value of the wrong type. Validate returns
	// them first.
	Diags Diagnostics
}

// Document is one SeccompPolicy.
type Document struct {
	// APIVersion and Kind identify the document type.
	APIVersion string
	Kind       string

	// Metadata names the policy.
	Metadata Metadata

	// Spec is the policy itself.
	Spec Spec

	file       string
	pos        map[string]Pos
	parseDiags Diagnostics
}

// Metadata is the metadata of a document.
type Metadata struct {
	// Name is required: a DNS label.
	Name string

	// Labels and Annotations are parsed and validated. No output writes
	// them.
	Labels      map[string]string
	Annotations map[string]string
}

// Spec is the spec of a document. Its fields are the YAML fields of the same
// name; an unset string is "".
type Spec struct {
	// Description is free text.
	Description string

	// Extends lists the policies layered under this one, shipped baselines
	// and policy files. Each is a filter of its own, and a call gets the
	// most restrictive verdict among them and this policy.
	Extends []Extends

	// GroupVersions fixes what the groups of other tools mean.
	GroupVersions GroupVersions

	// Target is the default target; the caller of Compile can override any
	// field.
	Target Target

	// DefaultAction is the action of calls no rule names. It is required.
	DefaultAction string

	// DefaultArgError is the errno of a DefaultAction of Errno.
	DefaultArgError string

	// DefaultArgMessage is the message of a DefaultAction of Trace.
	DefaultArgMessage string

	// BadArchAction is the action for a call from an architecture outside
	// the target. The default is KillThread.
	BadArchAction string

	// UnknownSyscallsArgError, when set, is the errno of system calls with
	// a number the policy does not know, as runc does for OCI output.
	UnknownSyscallsArgError string

	// Groups are the user groups in the order of the file.
	Groups []Group

	// Rules are the rules in the order of the file.
	Rules []Rule

	// Runtime is passed through to OCI and Docker output.
	Runtime Runtime
}

// Extends is one entry of spec.extends.
type Extends struct {
	// Builtin names a shipped baseline.
	Builtin string

	// Path names a policy file, relative to the extending file.
	Path string

	// Drop lists selectors the layer abstains on.
	Drop []string

	// Digest pins the content of the layer: one or more digests, each an
	// algorithm, a colon and the lower-case hex hash ("sha256:..."). Every
	// digest of an algorithm this release knows must match; the others are
	// skipped with a warning, so that a pin can carry a new algorithm next to
	// the old one while tools move over. YAML takes a string or a list.
	Digest []string
}

// GroupVersions pins what the groups of other tools mean.
type GroupVersions struct {
	// Systemd is the systemd release whose @systemd: groups the policy
	// means, such as "252".
	Systemd string
}

// Target says what a policy compiles for. In a document it is the default;
// a Target given to Validate, Lint or Compile overrides every field that is
// set.
type Target struct {
	// Architectures are architecture names as seccomp.ParseArch reads
	// them. Empty means every architecture.
	Architectures []string

	// Kernel is a release as bpf.ParseKernelVersion reads it. Empty means
	// the latest.
	Kernel string

	// Profile names a distribution kernel profile of kernel.Profile, such as
	// "rhel-9.4". It excludes Kernel; an override of either one replaces
	// both of the document.
	Profile string

	// Systemd picks the dialect of a systemd drop-in: the release of systemd
	// that will read it, such as "252". It does not change what a group
	// selector means; spec.groupVersions.systemd does.
	Systemd string

	// ActionFallback is "Error" (the default) or "Downgrade": what to do
	// with an action the target kernel lacks.
	ActionFallback string
}

// Group is a user group: spec.groups["@name"].
type Group struct {
	// Name is the name without the "@".
	Name string

	// Syscalls are the selectors of the group.
	Syscalls []string

	pos Pos
}

// Rule gives an action to a set of system calls.
type Rule struct {
	// Name is optional and unique; it is used in messages.
	Name string

	// Syscalls are the selectors.
	Syscalls []string

	// Action is the action name, such as "Errno".
	Action string

	// ArgError is the errno of Errno: a name, a number 1..4095 or its
	// negative.
	ArgError string

	// AllowZero permits an ArgError of 0.
	AllowZero bool

	// ArgMessage is the message of Trace, 0..65535.
	ArgMessage string

	// MatchArgs are conditions on the arguments of the call. They are
	// ANDed; a rule without them applies to every call of its syscalls.
	MatchArgs []MatchArg

	// Architectures limits the rule to these architectures.
	Architectures []string

	pos Pos
	at  string
}

// MatchArg is one entry of a rule's matchArgs: a condition on one argument
// of a system call, in the shape of Tetragon's ArgSelector.
type MatchArg struct {
	// Index is the argument position, 0 to 5.
	Index int

	// Operator is Equal, NotEqual, GreaterThan, LessThan, GreaterEqual,
	// LessEqual, InRange, NotInRange, Mask, AllBitsSet, NoBitsSet or
	// MaskedEqual.
	Operator string

	// Values are the operands as written: integers, symbolic constants such
	// as AF_INET, "|"-joined lists of them, and for InRange and NotInRange
	// "min:max" pairs.
	Values []string

	// Mask is the mask of MaskedEqual.
	Mask string

	// Width is 32 or 64, or 0 for the declared width of the argument.
	Width int

	hasIndex bool
	at       string
}

// Runtime is the OCI pass-through of spec.runtime.
type Runtime struct {
	// Flags are SECCOMP_FILTER_FLAG_* names.
	Flags []string

	// ListenerPath is the socket of the supervisor of Notify.
	ListenerPath string

	// ListenerMetadata is passed to the supervisor.
	ListenerMetadata string
}

// Pos returns the position of the field at path, such as "spec.defaultAction"
// or "spec.rules[1].syscalls[0]". It is the zero Pos for a path the document
// does not have.
func (d *Document) Pos(path string) Pos {
	return d.pos[path]
}

// Name returns metadata.name.
func (d *Document) Name() string { return d.Metadata.Name }
