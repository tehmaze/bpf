// Package i386mux lists the system calls that i386 multiplexes.
//
// The kernel reaches the socket calls through socketcall and the SysV IPC
// calls through ipc, and some of them have no i386 number of their own.
// Package seccomp lowers rules for these names to rules of the multiplexer,
// so a name here applies to i386 whether or not its table has it. Package
// policy reads the same list.
package i386mux
