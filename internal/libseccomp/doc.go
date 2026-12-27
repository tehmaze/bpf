// Package libseccomp records which system call names each libseccomp release resolves.
//
// OCI runtimes and systemd skip a rule, without an error, when their
// libseccomp cannot resolve its system call name. A deny rule then vanishes
// and an allow rule turns into a denial. [Release] maps the version of a
// distribution's package to a release of the table, and [Resolves] tells
// whether a rule for a name has an effect on an architecture with it.
//
// The table is recorded from builds of each release (testdata/gen.sh), for
// the names of package since: a name counts for an architecture when a rule
// for it covers the kernel's number of that call there. A name that the
// architecture does not have does not count. For the socket and IPC calls of
// x86 this is the number of the call itself; it says nothing about the
// socketcall and ipc multiplexers.
//
// The table describes upstream releases. A distribution may add system calls
// to its package without changing the upstream version.
package libseccomp
