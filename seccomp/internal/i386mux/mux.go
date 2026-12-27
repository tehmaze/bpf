package i386mux

const (
	// Socketcall is the i386 number of socketcall.
	Socketcall = 102

	// IPC is the i386 number of ipc.
	IPC = 117
)

// Call is how i386 reaches a multiplexed system call.
type Call struct {
	// NR is the multiplexer system call.
	NR uint32

	// Sub is the sub-call number in the first argument of the multiplexer.
	Sub uint64
}

// Name is the name of the multiplexer.
func (c Call) Name() string {
	if c.NR == IPC {
		return "ipc"
	}

	return "socketcall"
}

// Calls are the multiplexed system calls by name. Do not modify it.
var Calls = map[string]Call{
	"socket": {Socketcall, 1}, "bind": {Socketcall, 2}, "connect": {Socketcall, 3},
	"listen": {Socketcall, 4}, "accept": {Socketcall, 5}, "getsockname": {Socketcall, 6},
	"getpeername": {Socketcall, 7}, "socketpair": {Socketcall, 8}, "send": {Socketcall, 9},
	"recv": {Socketcall, 10}, "sendto": {Socketcall, 11}, "recvfrom": {Socketcall, 12},
	"shutdown": {Socketcall, 13}, "setsockopt": {Socketcall, 14}, "getsockopt": {Socketcall, 15},
	"sendmsg": {Socketcall, 16}, "recvmsg": {Socketcall, 17}, "accept4": {Socketcall, 18},
	"recvmmsg": {Socketcall, 19}, "sendmmsg": {Socketcall, 20},
	"semop": {IPC, 1}, "semget": {IPC, 2}, "semctl": {IPC, 3}, "semtimedop": {IPC, 4},
	"msgsnd": {IPC, 11}, "msgrcv": {IPC, 12}, "msgget": {IPC, 13}, "msgctl": {IPC, 14},
	"shmat": {IPC, 21}, "shmdt": {IPC, 22}, "shmget": {IPC, 23}, "shmctl": {IPC, 24},
}
