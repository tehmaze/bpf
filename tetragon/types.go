package tetragon

// The policy model mirrors the TracingPolicy schema of the supported
// Tetragon releases. Names and values keep their Tetragon spellings; where
// Tetragon accepts several spellings of an operator or action, the parser
// stores the canonical one (the Operator and ActionName constants) and keeps
// what was written in a Written field for messages.

// Kind is the kind of a policy document.
type Kind string

// Policy kinds.
const (
	// KindTracingPolicy is a cluster-wide policy.
	KindTracingPolicy Kind = "TracingPolicy"

	// KindTracingPolicyNamespaced applies to the pods of one namespace.
	KindTracingPolicyNamespaced Kind = "TracingPolicyNamespaced"
)

// APIVersion is the apiVersion of every policy document.
const APIVersion = "cilium.io/v1alpha1"

// Policy is one TracingPolicy or TracingPolicyNamespaced document.
type Policy struct {
	// Kind is the document kind.
	Kind Kind

	// Name and Namespace come from metadata; Namespace is empty for a
	// TracingPolicy.
	Name, Namespace string

	// Labels and Annotations come from metadata.
	Labels, Annotations map[string]string

	// Release is the Tetragon release the policy was checked against.
	Release Release

	// Spec is the policy body.
	Spec Spec

	// Diagnostics are the warnings and infos the parser found. Errors make
	// Parse fail instead.
	Diagnostics Diagnostics

	// Pos is where the document starts.
	Pos Pos
}

// Spec is the spec of a policy. Only the hook kinds this package evaluates
// have fields of their own; the others are listed in Unsupported.
type Spec struct {
	// KProbes are the kprobe hooks, in the order written.
	KProbes []*Hook

	// Tracepoints are the tracepoint hooks, in the order written.
	Tracepoints []*Hook

	// LSMHooks are the BPF LSM hooks, in the order written.
	LSMHooks []*Hook

	// UProbes are the uprobes, in the order written.
	UProbes []*Hook

	// USDTs are the USDT probes, in the order written.
	USDTs []*Hook

	// Lists are the named lists that calls and filter values refer to.
	Lists []*List

	// Options are the policy options.
	Options []Option

	// PodSelector and ContainerSelector restrict a policy to some workloads.
	// They are kept for messages; events carry no labels to match them
	// against.
	PodSelector, ContainerSelector *LabelSelector

	// Unsupported names the top-level fields that were present but are not
	// evaluated, such as "fentries" or "enforcers".
	Unsupported []string
}

// HookKind says what a Hook attaches to.
type HookKind string

// Hook kinds.
const (
	// HookKprobe is a kprobe (or kretprobe when Return is set).
	HookKprobe HookKind = "kprobe"

	// HookTracepoint is a tracepoint.
	HookTracepoint HookKind = "tracepoint"

	// HookLSM is a BPF LSM hook. It runs when the kernel calls the security
	// hook, before the operation takes effect, and has no return probe.
	HookLSM HookKind = "lsm"

	// HookUprobe is a uprobe: a probe on a symbol or offset of a binary or
	// shared library (or a uretprobe when Return is set).
	HookUprobe HookKind = "uprobe"

	// HookUSDT is a USDT probe: a static probe that a binary or shared library
	// describes in its ELF notes. It has no return probe.
	HookUSDT HookKind = "usdt"
)

// Hook is one entry of spec.kprobes, spec.tracepoints, spec.lsmhooks,
// spec.uprobes or spec.usdts.
type Hook struct {
	// Kind is the hook kind.
	Kind HookKind

	// Index is the position in spec.kprobes, spec.tracepoints,
	// spec.lsmhooks, spec.uprobes or spec.usdts.
	Index int

	// Call is the kprobe function as written; it can be "list:NAME". For an
	// LSM hook it is the hook name (the hook field), such as "file_open".
	Call string

	// Calls are the functions Call names: Call itself, or the members of the
	// list it refers to. For an LSM hook it holds the hook name alone.
	Calls []string

	// Subsystem and Event name a tracepoint.
	Subsystem, Event string

	// Raw marks a raw tracepoint.
	Raw bool

	// Path is the binary or shared library of a uprobe or USDT probe.
	Path string

	// Provider and Probe name a USDT probe of Path (the provider and name
	// fields).
	Provider, Probe string

	// Symbols are the symbols of Path a uprobe attaches to.
	Symbols []string

	// Offsets and Addrs are the file offsets and addresses of Path a uprobe
	// attaches to, next to or instead of Symbols.
	Offsets, Addrs []uint64

	// RefCtrOffsets are the reference counter (semaphore) offsets of a
	// uprobe, one per offset.
	RefCtrOffsets []uint64

	// Syscall marks a kprobe on a system call; Call is then a syscall name
	// such as "sys_write".
	Syscall bool

	// Return adds a return probe, which sees ReturnArg.
	Return bool

	// Message and Tags are copied into each event.
	Message string

	// Tags are copied into each event.
	Tags []string

	// Args are the arguments the hook reads.
	Args []Arg

	// ReturnArg is the return value the return probe reads.
	ReturnArg *Arg

	// ReturnArgAction is the action of a kprobe on the return value, such as
	// "TrackSock".
	ReturnArgAction string

	// Selectors are tried in order; at most five.
	Selectors []*Selector

	// IgnoreCallNotFound is ignore.callNotFound.
	IgnoreCallNotFound bool

	// Unsupported names the fields present but not evaluated, such as the
	// binaryDigests of a uprobe. Every verdict of the hook has a note on them.
	Unsupported []string

	// Pos is where the hook starts.
	Pos Pos
}

// Arg is one argument a hook reads.
type Arg struct {
	// Index is the argument's position in the function or the tracepoint
	// format.
	Index uint32

	// Type is the Tetragon type name, such as "int", "string", "file" or
	// "sock".
	Type string

	// Label names the argument in events.
	Label string

	// SizeArgIndex, ReturnCopy and MaxData control how buffers are read.
	SizeArgIndex uint32

	// ReturnCopy reads the buffer on return.
	ReturnCopy bool

	// MaxData reads up to the large buffer size.
	MaxData bool

	// Resolve, Source, BTFType and BTFTypeModule are kept as written.
	Resolve, Source, BTFType, BTFTypeModule string

	// Pos is where the argument starts.
	Pos Pos
}

// Selector is one entry of a hook's selectors. Its filters are ANDed.
type Selector struct {
	// Index is the position in the hook's selectors.
	Index int

	// Label is the optional selector label.
	Label string

	// MatchPIDs filter on the process ID.
	MatchPIDs []PIDFilter

	// MatchArgs filter on the hook's arguments.
	MatchArgs []ArgFilter

	// MatchReturnArgs filter on the return value.
	MatchReturnArgs []ArgFilter

	// MatchBinaries filter on the executable of the process.
	MatchBinaries []BinaryFilter

	// MatchParentBinaries filter on the executable of the parent.
	MatchParentBinaries []BinaryFilter

	// MatchNamespaces filter on namespaces.
	MatchNamespaces []NamespaceFilter

	// MatchNamespaceChanges filter on namespace changes.
	MatchNamespaceChanges []ChangesFilter

	// MatchCapabilities filter on capability sets.
	MatchCapabilities []CapabilityFilter

	// MatchCapabilityChanges filter on capability changes.
	MatchCapabilityChanges []CapabilityFilter

	// MatchActions run when the selector matches. Empty means Post.
	MatchActions []Action

	// MatchReturnActions run when matchReturnArgs match.
	MatchReturnActions []Action

	// Unsupported names the filters present but not evaluated, such as
	// "matchCEL" or "matchUserCallers". When the other filters of the selector
	// match, the verdict is unknown.
	Unsupported []string

	// Pos is where the selector starts.
	Pos Pos
}

// Operator is a filter operator, in its canonical spelling.
type Operator string

// Operators.
const (
	OpEqual              Operator = "Equal"
	OpNotEqual           Operator = "NotEqual"
	OpPrefix             Operator = "Prefix"
	OpNotPrefix          Operator = "NotPrefix"
	OpPostfix            Operator = "Postfix"
	OpNotPostfix         Operator = "NotPostfix"
	OpMask               Operator = "Mask"
	OpGreaterThan        Operator = "GreaterThan"
	OpLessThan           Operator = "LessThan"
	OpInRange            Operator = "InRange"
	OpNotInRange         Operator = "NotInRange"
	OpIn                 Operator = "In"
	OpNotIn              Operator = "NotIn"
	OpInMap              Operator = "InMap"
	OpNotInMap           Operator = "NotInMap"
	OpSAddr              Operator = "SAddr"
	OpDAddr              Operator = "DAddr"
	OpNotSAddr           Operator = "NotSAddr"
	OpNotDAddr           Operator = "NotDAddr"
	OpSPort              Operator = "SPort"
	OpDPort              Operator = "DPort"
	OpNotSPort           Operator = "NotSPort"
	OpNotDPort           Operator = "NotDPort"
	OpSPortPriv          Operator = "SPortPriv"
	OpDPortPriv          Operator = "DPortPriv"
	OpNotSPortPriv       Operator = "NotSPortPriv"
	OpNotDPortPriv       Operator = "NotDPortPriv"
	OpProtocol           Operator = "Protocol"
	OpFamily             Operator = "Family"
	OpState              Operator = "State"
	OpCapabilitiesGained Operator = "CapabilitiesGained"
	OpSubString          Operator = "SubString"
	OpSubStringIgnCase   Operator = "SubStringIgnCase"
	OpFileType           Operator = "FileType"
	OpNotFileType        Operator = "NotFileType"
)

// ArgFilter is one entry of matchArgs or matchReturnArgs.
type ArgFilter struct {
	// Index is the argument the filter reads: Arg.Index of one of the hook's
	// arguments. It is 0 for matchReturnArgs.
	Index uint32

	// Args is the args field of newer releases, kept as written.
	Args []uint32

	// Operator is the canonical operator; Written is how it was spelled.
	Operator Operator

	// Written is the operator as spelled in the policy.
	Written string

	// Values are the values as written, with list references ("list:NAME")
	// left in place.
	Values []string

	// Pos is where the filter starts.
	Pos Pos
}

// BinaryFilter is one entry of matchBinaries or matchParentBinaries.
type BinaryFilter struct {
	// Operator is In, NotIn, Prefix, NotPrefix, Postfix or NotPostfix.
	Operator Operator

	// Written is the operator as spelled in the policy.
	Written string

	// Values are paths or path parts.
	Values []string

	// FollowChildren extends the match to the children of a matching
	// process.
	FollowChildren bool

	// Pos is where the filter starts.
	Pos Pos
}

// PIDFilter is one entry of matchPIDs.
type PIDFilter struct {
	// Operator is In or NotIn.
	Operator Operator

	// Written is the operator as spelled in the policy.
	Written string

	// Values are process IDs.
	Values []uint32

	// IsNamespacePID compares the PID as seen in the process's PID
	// namespace.
	IsNamespacePID bool

	// FollowForks extends the match to forked children.
	FollowForks bool

	// Pos is where the filter starts.
	Pos Pos
}

// NamespaceFilter is one entry of matchNamespaces.
type NamespaceFilter struct {
	// Namespace is the namespace type, such as "Mnt" or "Pid", as written.
	Namespace string

	// Operator is In or NotIn.
	Operator Operator

	// Written is the operator as spelled in the policy.
	Written string

	// Values are namespace inode numbers, or "host_ns".
	Values []string

	// Pos is where the filter starts.
	Pos Pos
}

// ChangesFilter is one entry of matchNamespaceChanges.
type ChangesFilter struct {
	// Operator is In or NotIn.
	Operator Operator

	// Written is the operator as spelled in the policy.
	Written string

	// Values are namespace types.
	Values []string

	// Pos is where the filter starts.
	Pos Pos
}

// CapabilityFilter is one entry of matchCapabilities or
// matchCapabilityChanges.
type CapabilityFilter struct {
	// Type is "Effective", "Inheritable" or "Permitted", as written.
	Type string

	// Operator is In or NotIn.
	Operator Operator

	// Written is the operator as spelled in the policy.
	Written string

	// IsNamespaceCapability compares capabilities relative to the user
	// namespace.
	IsNamespaceCapability bool

	// Values are capability names such as "CAP_SYS_ADMIN".
	Values []string

	// Pos is where the filter starts.
	Pos Pos
}

// ActionName is an action, in its canonical spelling.
type ActionName string

// Actions.
const (
	ActionPost                        ActionName = "Post"
	ActionNoPost                      ActionName = "NoPost"
	ActionSigkill                     ActionName = "Sigkill"
	ActionSignal                      ActionName = "Signal"
	ActionOverride                    ActionName = "Override"
	ActionGetURL                      ActionName = "GetUrl"
	ActionDNSLookup                   ActionName = "DnsLookup"
	ActionTrackSock                   ActionName = "TrackSock"
	ActionUntrackSock                 ActionName = "UntrackSock"
	ActionNotifyEnforcer              ActionName = "NotifyEnforcer"
	ActionCleanupEnforcerNotification ActionName = "CleanupEnforcerNotification"
	ActionSet                         ActionName = "Set"
	ActionUpdateState                 ActionName = "UpdateState"
	ActionFollowFd                    ActionName = "FollowFd"
	ActionUnfollowFd                  ActionName = "UnfollowFd"
	ActionCopyFd                      ActionName = "CopyFd"
)

// Action is one entry of matchActions or matchReturnActions.
type Action struct {
	// Name is the canonical action; Written is how it was spelled.
	Name ActionName

	// Written is the action as spelled in the policy.
	Written string

	// ArgError is the error Override returns, such as -1 for EPERM.
	ArgError int32

	// ArgSig is the signal Signal sends.
	ArgSig uint32

	// ArgIndex, ArgSock, ArgValue, ArgURL and ArgFqdn are the other action
	// arguments, kept as written.
	ArgIndex, ArgSock uint32

	// ArgValue is the value Set writes.
	ArgValue uint64

	// ArgRegs are the register assignments of an Override on a uprobe, such as
	// "rax=11" or "pc=%x30", as written. The names depend on the architecture.
	ArgRegs []string

	// ArgNewSymbol, ArgNewAddr, ArgNewOffset and Sopath are the target of an
	// Override that redirects a uprobe to another function (Tetragon
	// v1.8.0). Sopath is the shared library of ArgNewSymbol.
	ArgNewSymbol, Sopath string
	ArgNewAddr           uint64
	ArgNewOffset         int64

	// ArgURL is the URL GetUrl requests.
	ArgURL string

	// ArgFqdn is the name DnsLookup resolves.
	ArgFqdn string

	// RateLimit and RateLimitScope limit how often Post sends an event.
	RateLimit, RateLimitScope string

	// KernelStackTrace, UserStackTrace and ImaHash add data to a posted
	// event.
	KernelStackTrace, UserStackTrace, ImaHash bool

	// Pos is where the action starts.
	Pos Pos
}

// List is one entry of spec.lists.
type List struct {
	// Name is how calls and values refer to the list ("list:NAME").
	Name string

	// Type is the list type as written, such as "syscalls" or
	// "generated_syscalls"; empty for a plain list.
	Type string

	// Values are the members as written.
	Values []string

	// Pattern is the regular expression of a generated list.
	Pattern string

	// Validated is the validated field.
	Validated bool

	// Pos is where the list starts.
	Pos Pos
}

// Option is one entry of spec.options.
type Option struct {
	Name, Value string

	// Pos is where the option starts.
	Pos Pos
}

// LabelSelector is a Kubernetes label selector, kept as written.
type LabelSelector struct {
	// MatchLabels are the required labels.
	MatchLabels map[string]string

	// MatchExpressions are the set-based requirements.
	MatchExpressions []LabelRequirement
}

// LabelRequirement is one entry of matchExpressions.
type LabelRequirement struct {
	Key, Operator string
	Values        []string
}

// Hooks returns the kprobes, then the tracepoints, the LSM hooks, the uprobes
// and the USDT probes.
func (p *Policy) Hooks() []*Hook {
	hs := make([]*Hook, 0, len(p.Spec.KProbes)+len(p.Spec.Tracepoints)+len(p.Spec.LSMHooks)+len(p.Spec.UProbes)+len(p.Spec.USDTs))
	hs = append(hs, p.Spec.KProbes...)
	hs = append(hs, p.Spec.Tracepoints...)
	hs = append(hs, p.Spec.LSMHooks...)

	hs = append(hs, p.Spec.UProbes...)

	return append(hs, p.Spec.USDTs...)
}

// List returns the list called name, or nil.
func (p *Policy) List(name string) *List {
	for _, l := range p.Spec.Lists {
		if l.Name == name {
			return l
		}
	}

	return nil
}
