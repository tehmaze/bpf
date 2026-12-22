package tetragon

import "time"

// EventKind is the kind of an event.
type EventKind string

// Event kinds, as named in Tetragon's export.
const (
	// EventKprobe is a process_kprobe event.
	EventKprobe EventKind = "process_kprobe"

	// EventTracepoint is a process_tracepoint event.
	EventTracepoint EventKind = "process_tracepoint"

	// EventLSM is a process_lsm event. Function holds the LSM hook name, such
	// as "file_open".
	EventLSM EventKind = "process_lsm"

	// EventUprobe is a process_uprobe event. Path holds the binary or shared
	// library and Symbol the symbol the uprobe fired on.
	EventUprobe EventKind = "process_uprobe"

	// EventUSDT is a process_usdt event. Path holds the binary or shared
	// library, and Provider and Probe name the probe.
	EventUSDT EventKind = "process_usdt"
)

// Event is one hook firing: what a policy is evaluated against. It comes
// from Tetragon's export or from a fixture file.
type Event struct {
	// Kind is the event kind.
	Kind EventKind

	// Name names the event in a fixture file; empty for exported events.
	Name string

	// Function is the kprobe function, as exported (for a syscall kprobe
	// this can be the arch-prefixed symbol, such as "__x64_sys_write"), or
	// the name of the LSM hook of a process_lsm event.
	Function string

	// Subsystem and Event name a tracepoint.
	Subsystem, Event string

	// Path and Symbol name the uprobe of a process_uprobe event; Symbol is
	// empty when the probe was set by offset or address. Path is also the
	// binary of a process_usdt event.
	Path, Symbol string

	// Provider and Probe name the probe of a process_usdt event.
	Provider, Probe string

	// Args are the hook's arguments, in the order of the hook's args.
	Args []Value

	// Return is the return value of a kretprobe; nil when there is none.
	Return *Value

	// Process is the process the hook fired in.
	Process Process

	// Parent is its parent, nil when unknown.
	Parent *Process

	// Ancestors are the binaries of the parent, grandparent and so on,
	// nearest first, as far as they are known. followChildren needs them.
	Ancestors []string

	// Node is the name of the node the event comes from (node_name in an
	// export); empty when unknown. A PID only identifies a process on its node.
	Node string

	// Time is when the event happened; zero when unknown.
	Time time.Time

	// Observed is what Tetragon itself reported for an exported event, or
	// what a fixture expects; nil when neither is known.
	Observed *Observed

	// Pos is where the event is in its file (the line of a JSON export).
	Pos Pos
}

// nodePID identifies a running process: PIDs repeat from node to node.
type nodePID struct {
	node string
	pid  uint32
}

// Observed is the outcome reported by Tetragon (in an export) or expected
// by a fixture.
type Observed struct {
	// PolicyName is the policy that produced the event.
	PolicyName string

	// Action is the exported action, such as "KPROBE_ACTION_SIGKILL", or a
	// canonical ActionName in a fixture.
	Action string

	// ReturnAction is the exported return action.
	ReturnAction string

	// Posted reports whether the event was exported at all; a fixture can
	// expect an event not to be posted.
	Posted bool

	// Selector is the index of the selector a fixture expects to decide;
	// -1 means none, and nil means not stated.
	Selector *int

	// Actions are the actions a fixture expects to run.
	Actions []ActionName

	// Killed and Errno are enforcement outcomes recorded by the VM oracle.
	Killed bool

	// Errno is the error the call returned, 0 for none.
	Errno int32

	// Message and Tags are as exported.
	Message string

	// Tags are as exported.
	Tags []string
}

// Process is the process an event happened in.
type Process struct {
	// ExecID and ParentExecID are Tetragon's process identifiers.
	ExecID, ParentExecID string

	// PID and TID are as seen from the host; NSPID is as seen in the
	// process's PID namespace, 0 when unknown.
	PID, TID, NSPID uint32

	// UID is the real user ID.
	UID uint32

	// Binary is the path of the executable.
	Binary string

	// Arguments is the command line after the binary, as exported.
	Arguments string

	// Cwd is the working directory.
	Cwd string

	// Namespaces maps a namespace type in Tetragon's export spelling
	// ("mnt", "pid", "net", "uts", "ipc", "cgroup", "user", "time",
	// "pid_for_children", "time_for_children") to the namespace. They are
	// the namespaces the filters see when the hook fires. Tetragon's export
	// shows those of the exec instead (see ReadExport).
	Namespaces map[string]Namespace

	// ExecNamespaces are the namespaces matchNamespaceChanges compares
	// Namespaces with: the ones Tetragon recorded at the first exec of the
	// process after its fork. Nil means unknown, which is not the same as
	// a process without namespaces.
	ExecNamespaces map[string]Namespace

	// StateAtExec reports that Namespaces and Caps are as they were at the
	// process's last exec, not at the hook: Tetragon's export shows a
	// process that way. A change made after that exec does not show.
	StateAtExec bool

	// ExecCaps are the capability sets matchCapabilityChanges compares
	// Caps with, recorded at the same point as ExecNamespaces. Nil means
	// unknown.
	ExecCaps *Capabilities

	// Caps are the capability sets.
	Caps Capabilities

	// CapsKnown reports that the event carried the capability sets. Tetragon
	// leaves them out of exported processes unless it runs with the
	// matching option, so empty Caps with CapsKnown false means unknown, not
	// "no capabilities". Caps are those at the hook, like Namespaces.
	CapsKnown bool

	// Pod is the Kubernetes pod name and Namespace its namespace; empty
	// outside Kubernetes.
	Pod, PodNamespace string
}

// Namespace is one namespace of a process.
type Namespace struct {
	// Inum is the inode number of the namespace.
	Inum uint32

	// IsHost reports that it is the host's (the initial) namespace.
	IsHost bool
}

// Capabilities are the capability sets of a process, as capability names
// such as "CAP_SYS_ADMIN".
type Capabilities struct {
	Permitted, Effective, Inheritable []string
}

// ValueKind is the kind of an argument value.
type ValueKind string

// Value kinds. They group Tetragon's argument types by how a value is
// compared: an "int" and an "int32" argument are both ValueInt.
const (
	// ValueInt is a signed integer.
	ValueInt ValueKind = "int"

	// ValueUint is an unsigned integer, including size_t.
	ValueUint ValueKind = "uint"

	// ValueString is a string or a char buffer read as text.
	ValueString ValueKind = "string"

	// ValueBytes is a byte buffer.
	ValueBytes ValueKind = "bytes"

	// ValuePath is a file, path or dentry; Str holds the path.
	ValuePath ValueKind = "path"

	// ValueSock is a socket, sock or skb; Sock holds the details.
	ValueSock ValueKind = "sock"

	// ValueCaps is a capability set or a cred; Caps holds it.
	ValueCaps ValueKind = "caps"

	// ValueOther is any other type; Raw holds the exported JSON.
	ValueOther ValueKind = "other"
)

// Value is one argument or return value of an event.
type Value struct {
	// Kind says which fields are set.
	Kind ValueKind

	// Type is the Tetragon argument type, such as "int" or "file", when
	// known.
	Type string

	// Label is the argument label.
	Label string

	// Int holds ValueInt; Uint holds ValueUint.
	Int int64

	// Uint holds ValueUint.
	Uint uint64

	// Str holds ValueString and ValuePath.
	Str string

	// Bytes holds ValueBytes.
	Bytes []byte

	// Flags and Permission come with a ValuePath, as exported.
	Flags, Permission string

	// Sock holds ValueSock.
	Sock *Sock

	// Caps holds ValueCaps.
	Caps *Capabilities

	// Raw is the exported JSON of the argument, kept for ValueOther and for
	// messages.
	Raw []byte
}

// Sock describes a socket argument.
type Sock struct {
	// Family, Type, Protocol and State are as exported, such as "AF_INET",
	// "SOCK_STREAM", "IPPROTO_TCP" and "TCP_SYN_SENT".
	Family, Type, Protocol, State string

	// Saddr and Daddr are the source and destination addresses.
	Saddr, Daddr string

	// Sport and Dport are the ports.
	Sport, Dport uint32
}

// EventSet is a list of events read from one or more files, with the
// processes seen in them.
type EventSet struct {
	// Events are the kprobe and tracepoint events, in file order.
	Events []*Event

	// Processes maps an exec ID to the process started by that exec.
	Processes map[string]*Process

	// baseline maps a process to the process of its first exec event seen so
	// far; ReadExport uses it for Process.ExecNamespaces and ExecCaps.
	baseline map[nodePID]*Process
}
