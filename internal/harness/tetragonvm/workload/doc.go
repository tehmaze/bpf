// Package workload is the guest-side workload helper of the Tetragon VM
// harness (the tvw command).
//
// Each subcommand performs one syscall-level action with the raw system call
// (no libc, no retry, no Go runtime wrapper that changes the result) and
// prints one JSON line with the return value and errno, so a policy that kills
// the process or overrides the return value shows up in the report:
//
//	noop                                 does nothing, ret 0
//	open <path> [flags] [mode]           open(2)
//	openat <dirfd|cwd> <path> [flags] [mode]
//	write <path> <data>                  openat(O_WRONLY|O_CREAT|O_TRUNC), then write(2)
//	read <path> [n]                      openat(O_RDONLY), then read(2)
//	unlink <path>                        unlink(2)
//	setuid <uid>                         setuid(2)
//	connect tcp|udp <ip:port>            socket(2), then connect(2)
//	mount <source> <target> <fstype> [flags] [data]
//	ptrace-attach <pid|child>            PTRACE_ATTACH, then detach; "child" starts a sleeper
//	exec <path> [args...]                execve(2); the new program prints its own report
//	sleep <duration>                     waits, ret 0
//	link <old> <new>                     linkat(2) with AT_FDCWD for both
//	symlink <target> <linkpath>          symlinkat(2)
//	dup <fd>, dup2 <old> <new>           dup(2), dup2(2)
//	dup-i386 <fd>, dup2-i386 <old> <new> the same through the 32-bit ABI (int 0x80, amd64 only)
//	clock-settime [clockid]              sets the clock to its current reading
//	unshare <ns> <subcommand> [args...]  unshare(2) of uts, ipc, mnt, net or cgroup, then the subcommand
//	capset-drop <cap> <subcommand> [args...]
//	                                     capset(2) without the capabilities (CAP_X, a number or "all", joined by "|"),
//	                                     then the subcommand
//	capset-drop-effective <cap> <subcommand> [args...]
//	                                     the same for the effective set only
//	uprobe [count] [hold]                calls a Go function, the target of the uprobe cases
//	uprobe-c <n>                         calls a function with the C calling convention; ret is n*2+1
//	usdt main|other|twice <n> <m> <string>
//	                                     passes a USDT probe site (twice: both sites of one probe); ret is the
//	                                     variable that the first argument of the probe points to
//	seq <subcommand> [args...] [-- <subcommand> [args...]]...
//	                                     runs the subcommands in turn on the same thread
//	gate <subcommand> [args...]          waits for the end of standard input, then runs the subcommand
//	serve                                starts scenario steps as its children, see package steps
//
// Flags are names joined by "|" (rdonly, wronly, rdwr, creat, excl, trunc,
// append, nonblock, directory, nofollow, cloexec) or a number. Mount flags
// are ro, nosuid, nodev, noexec, remount, bind, or a number.
//
// unshare and capset-drop change the calling thread only, and run the
// subcommand on it. After the change the helper reads the thread's namespaces
// and capability sets into the report's State, because Tetragon's export shows
// the process as it was at exec.
//
// The report is a [scenario.HelperResult]. Its Ret and Errno are those of the
// first call that failed, else of the last call. The process exits with 0
// whatever the syscalls returned; an unusable command line exits with 2.
package workload
