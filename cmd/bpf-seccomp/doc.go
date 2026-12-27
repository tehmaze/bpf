// Command bpf-seccomp checks and compiles YAML seccomp policies.
//
// The policies are written in the language of package seccomp/policy.
//
// Usage:
//
//	bpf-seccomp validate [flags] FILE...
//	bpf-seccomp lint     [flags] FILE...
//	bpf-seccomp compile  -to oci|docker|spo|bpf|systemd [flags] FILE
//	bpf-seccomp import   -from oci|docker|spo [flags] FILE
//	bpf-seccomp fmt      [-l] [-w] [-d] FILE...
//	bpf-seccomp groups   [NAME]
//	bpf-seccomp check    [flags] [-builtin NAME | FILE]
//
// FILE is a policy file, or "-" for standard input. In place of a file,
// -builtin NAME selects a shipped baseline such as internet-facing-daemon.
//
// The flags -arch, -kernel, -profile, -fallback and -systemd override the
// target of the policy: a comma-separated list of architectures, a kernel
// release such as 5.10, a distribution kernel profile such as rhel-9.4, Error
// or Downgrade for an action the kernel lacks, and the systemd release that
// reads a drop-in. -kernel and -profile exclude each other, and either one
// replaces both the kernel and the profile of the policy.
//
// A diagnostic is printed as FILE:LINE:COL: error SPxxxx: message, or as
// FILE: error SPxxxx: message when it has no position. A file that is not
// YAML is reported the same way. An invalid -arch, -kernel or -profile is a
// usage error that names the flag.
//
// validate prints the errors of each file and exits 1 if there are any. lint
// prints the warnings and infos besides. compile writes OCI seccomp JSON,
// Docker profile JSON, a Security Profiles Operator SeccompProfile (YAML),
// the raw classic BPF program (struct sock_filter records, little endian) or
// a systemd drop-in to standard output or to -o; the text formats end with a
// newline. Only raw BPF output reports SP2005, for a badArchAction of
// KillThread, written or by default: KillProcess is the better choice there,
// and the other formats cannot express it.
//
// The SeccompProfile takes -spo-name (metadata.name, by default the name of
// the policy); the resource is cluster scoped, so it has no namespace.
// -spo-base NAME writes spec.baseProfileName
// and only the rules beyond the shipped baseline NAME, and fails when the
// policy is not that baseline with rules added, because the operator merges a
// base by union. The resource has no field for a default errno other than
// EPERM, so the encoder refuses one. It has no rules per architecture, so a
// policy whose rules differ between architectures compiles to it for one
// architecture only, as for OCI.
//
// The drop-in takes -native (the machine of the unit: the policy is cut to
// the architectures of that machine's family), -groups (compress into
// @groups), -systemd-build NAME and -systemd-groups FILE (see below),
// -lossy strict (write stricter verdicts for what systemd cannot
// express) and -no-reset. It writes SystemCallArchitectures=native when the
// policy has one architecture, SystemCallArchitectures= with the names of
// the architectures when it has some but not all of the family of the
// machine, and only the empty reset assignment when it has the whole family.
// A badArchAction of KillProcess is refused (SP1040), whichever
// architectures the policy has.
//
// The groups that -groups compresses into are those of the pinned upstream
// release. -systemd-build el9 or el10 takes the groups of RHEL 9 or 10 and
// their clones instead, whose systemd differs from upstream.
// -systemd-groups FILE takes the groups of any other systemd: save the output
// of systemd-analyze syscall-filter on the host that will read the drop-in
// and name the file. -systemd still picks the release whose rules apply (the
// newest one by default); the two group flags exclude each other.
// -systemd-groups host runs systemd-analyze on this machine instead of reading
// a file, for a drop-in compiled where the unit runs. Without either flag the
// command says on standard error that it used the built-in groups.
// Example:
//
//	systemd-analyze syscall-filter > groups.txt
//	bpf-seccomp compile -to systemd -systemd 255 -groups -systemd-groups groups.txt policy.yaml
//
// -manifest FILE also writes a JSON manifest: the compiler, every layer with
// its content hash and drops, and the system calls of every verdict per
// architecture. The compiler is the module version for a release, and
// "bpf-seccomp (devel)" for any other build. For the BPF program,
// -no-optimize skips the optimizer and writes the program as the compiler
// lays it out; with another format it is a usage error. groups lists the
// built-in groups, or the system calls of one.
//
// # import
//
// import writes the policy that decides as the profile FILE does: OCI seccomp
// JSON, a Docker profile or a Security Profiles Operator SeccompProfile, as
// -from says. -name sets metadata.name, by default the name of an SPO profile,
// else the base name of the file; for an SPO file with several documents it
// picks one, and the base profiles must be documents of the same file. -arch
// lists the architectures, a subset of those of the profile; a profile without
// architectures is for x86_64 unless -arch says otherwise. -no-groups writes
// calls by name and -o names the output file.
//
// A Docker profile is resolved for one container: the first architecture of
// -arch (x86_64 and its sub-architectures by default), the capabilities of
// -caps (Docker's default set, or none) and the kernel of -kernel (by default
// one that meets every minKernel). A note on standard error and
// spec.description say which. Flags and listener settings are not imported.
// A profile the language cannot say is an error that names the rule, with exit
// status 1.
//
// # fmt
//
// fmt puts the keys of each mapping of a policy file in the order of the
// language and indents by two spaces. Comments, blank lines, document
// separators and values stay as they are. -l lists the files that differ, -w
// rewrites them and -d prints a diff; without them the result goes to standard
// output. It exits 1 for a file that is not YAML, and 0 for one that differs.
//
// # check
//
// check compares a policy with the machine it runs on. FILE is a policy, or a
// compiled OCI or Docker profile; -name picks the document of a file with
// several, and without a policy only the machine is checked. It reads files
// and calls seccomp(2) without a filter, and changes nothing.
//
// It reports the system calls of the kernel that the tables do not know, read
// from tracefs or /proc/kallsyms; the rule names that the libseccomp of
// -libseccomp, else of -profile, else the installed one cannot resolve; the
// actions and runtime.flags of the policy that the kernel lacks; errno values
// above 4095; and with -pid whether a filter is in force for a process. Away
// from Linux only the libseccomp and errno checks run. -arch limits the check
// to some architectures; the default is those of the policy that the machine
// runs. -format json prints an object with the findings and the host.
//
// The exit status is 0 on success, 1 when a policy has errors or cannot be
// written in the chosen format, and 2 for a usage error. check exits 1 for a
// finding of severity error or warning, and 2 when nothing could be checked
// or a file could not be read.
package main
