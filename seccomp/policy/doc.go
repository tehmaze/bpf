// Package policy reads, checks and compiles the YAML seccomp policy language.
//
// A policy is a Kubernetes-style document (apiVersion
// seccomp.maze.io/v1alpha1, kind SeccompPolicy) that names system
// calls, groups of them and an action for each rule. Compile turns it into a
// seccomp.Policy and from there into OCI or Docker seccomp JSON, into a
// systemd drop-in (Compiled.Systemd) or into raw classic BPF. The package
// keeps the YAML module out of package seccomp.
//
// # The language
//
//	apiVersion: seccomp.maze.io/v1alpha1
//	kind: SeccompPolicy
//	metadata:
//	  name: example
//	spec:
//	  defaultAction: Errno
//	  defaultArgError: EPERM
//	  groups:
//	    "@app-io": [read, write, "@open"]
//	  rules:
//	    - name: allow-io
//	      syscalls: ["@app-io", "@epoll", "!creat"]
//	      action: Allow
//
// Unknown fields are errors. A rule's syscalls list holds selectors: a name
// (read), a built-in or user group (@open), a group of systemd
// (@systemd:system-service) or an exclusion of any of these (!read,
// !@open). Selectors are applied from left to right and the first one must
// not be an exclusion. When several rules match a call, the most restrictive
// action wins; the order of rules never matters. A call that no rule names
// gets defaultAction.
//
// Actions follow the spelling of Tetragon's TracingPolicy where the meaning
// is the same: Allow, Log, Errno (with argError), Trap, Trace (with
// argMessage), Notify, KillThread and KillProcess. Tetragon spellings this
// language does not use, such as Override or sys_write, are errors that say
// what to write instead.
//
// # Built-in groups and baselines
//
// The groups (BuiltinGroups) are a semantic set of our own, kept in one
// versioned data file. The baseline internet-facing-daemon (Builtin) is a
// deny list of calls that a network daemon has no use for. Its content may
// change between releases while the language is v1alpha1; every change is
// listed in the changelog.
//
// # Diagnostics
//
// Parse reads the YAML and records structural problems; Validate and Lint
// return Diagnostics, each with file:line:column, a stable code (SP1xxx for
// errors, SP2xxx for warnings and infos) and the rule name when there is
// one. The schema in schema/seccomppolicy.v1alpha1.json describes the same
// documents for editors.
//
// # Writing a document
//
// Marshal writes a seccomp.Policy as one document, with built-in groups, that
// compiles to a filter with the same verdicts.
//
// # systemd
//
// Compiled.Systemd writes the seccomp directives of a unit. target.systemd
// picks the release that reads the drop-in; spec.groupVersions.systemd only
// fixes what @systemd: selectors in the policy mean. What a drop-in cannot say
// is reported per rule with the code SP1040, or replaced by a stricter verdict
// with LossyStrict (SP2010).
//
// # Arguments
//
// A rule's matchArgs test the arguments of the call, ANDed, with the shape of
// Tetragon's ArgSelector: index, operator (Equal, NotEqual, GreaterThan,
// LessThan, GreaterEqual, LessEqual, InRange, NotInRange, Mask, AllBitsSet,
// NoBitsSet, MaskedEqual), values and, for MaskedEqual, mask. Values are
// integers, constants of the Linux uapi headers (Constant: AF_INET,
// O_DIRECTORY, CLONE_NEWNS and so on, with the value of each architecture) or
// constants joined with |. A comparison has the declared width of its argument
// (ArgWidth), so that a deny rule on an int is not bypassed through the upper
// half of the register; width: 32 or 64 overrides it. A conditional rule on a
// call that i386 passes through socketcall or ipc is an error unless the rule's
// architectures leave i386 out. OCI and Docker output write what libseccomp can
// take, and a systemd drop-in writes the rules that equal what
// RestrictAddressFamilies=, RestrictNamespaces=, LockPersonality=,
// MemoryDenyWriteExecute=, RestrictSUIDSGID= or RestrictRealtime= install as
// those directives.
//
// # Layers
//
// spec.extends lists layers: shipped baselines (builtin) and policy files
// (path). A call gets the verdict the layers and the policy would give as
// separate filters, installed in that order: the most restrictive class
// wins, and between verdicts of one class the newest. drop makes a layer
// abstain on some calls, and digest pins a layer's content hash with one or
// more algorithms. Compiled.Policy is the stacked policy (seccomp.Stack),
// Compiled.CompileLayers gives one program per layer, and Compiled.Manifest
// lists the layers, their hashes and the verdicts per architecture.
//
// # Distribution kernels
//
// The field target.profile names a distribution kernel profile of package
// kernel, such as rhel-9.4, in place of target.kernel. Its actions and system
// calls decide what the target has, and its systemd is the default release
// and build of a drop-in.
package policy
