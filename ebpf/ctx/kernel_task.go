package ctx

import "errors"

// nsMember describes one namespace pointer of struct nsproxy.
type nsMember struct {
	member string // member of nsproxy
	typ    string // struct it points to
	inum   uint32 // inode number of the namespace
}

// nsMembers are the namespaces that Task models, with the inode numbers the
// kernel gives its initial namespaces (the 0xeffffffN range). The inode
// number of the PID namespace comes from [Task.NSIno] when it is set.
var nsMembers = []nsMember{
	{"uts_ns", "uts_namespace", 0xeffffffe},
	{"ipc_ns", "ipc_namespace", 0xeffffffd},
	{"mnt_ns", "mnt_namespace", 0xf0000000},
	{"pid_ns_for_children", "pid_namespace", 0xeffffffc},
	{"net_ns", "net", 0xf0000098},
	{"time_ns", "time_namespace", 0xeffffffa},
	{"time_ns_for_children", "time_namespace", 0xeffffffa},
	{"cgroup_ns", "cgroup_namespace", 0xeffffffb},
}

// Task builds a task_struct for t and sets t.Addr to its address, which
// bpf_get_current_task then returns. A fresh set of objects is built on each
// call.
//
// The task's pid and tgid come from t.PID and t.TGID, and comm from t.Comm
// (cut to 15 bytes). real_parent and parent point to a second task, a
// process with ID 1 named "init" whose parent and group leader are itself.
// group_leader is the task itself, or, when t.PID differs from t.TGID, a
// separate leader with pid and tgid set to t.TGID. cred and real_cred point
// to one struct cred whose uid, euid, suid and fsuid are t.UID and whose
// gid, egid, sgid and fsgid are t.GID. nsproxy points to a struct nsproxy
// with a namespace object for each of uts_ns, ipc_ns, mnt_ns,
// pid_ns_for_children (level 0), net_ns, time_ns, time_ns_for_children and
// cgroup_ns, each with ns.inum set. loginuid.val is t.UID. All other
// fields, and mm, are zero or NULL.
//
// A member that the BTF does not have is skipped, as are the namespace
// objects of a missing type: older kernels lack time_ns and, before the
// ns_common embedding, ns.inum. Only a BTF without struct task_struct fails.
func (k *Kernel) Task(t *Task) (*Object, error) {
	cred, err := k.cred(t.UID, t.GID)
	if err != nil {
		return nil, err
	}
	ns, err := k.nsproxy(t)
	if err != nil {
		return nil, err
	}
	root, err := k.cred(0, 0)
	if err != nil {
		return nil, err
	}
	initTask, err := k.newTask(1, 1, "init", root, ns)
	if err != nil {
		return nil, err
	}
	for _, p := range []string{"real_parent", "parent", "group_leader"} {
		if err := optPtr(initTask, p, initTask); err != nil {
			return nil, err
		}
	}
	task, err := k.newTask(t.PID, t.TGID, t.Comm, cred, ns)
	if err != nil {
		return nil, err
	}
	leader := task
	if t.PID != t.TGID {
		if leader, err = k.newTask(t.TGID, t.TGID, t.Comm, cred, ns); err != nil {
			return nil, err
		}
		if err := optPtr(leader, "group_leader", leader); err != nil {
			return nil, err
		}
	}
	for _, o := range []*Object{task, leader} {
		for _, p := range []string{"real_parent", "parent"} {
			if err := optPtr(o, p, initTask); err != nil {
				return nil, err
			}
		}
	}
	if err := optPtr(task, "group_leader", leader); err != nil {
		return nil, err
	}
	t.Addr = task.addr
	return task, nil
}

func (k *Kernel) newTask(pid, tgid uint32, comm string, cred, ns *Object) (*Object, error) {
	o, err := k.Alloc("task_struct")
	if err != nil {
		return nil, err
	}
	if len(comm) > 15 {
		comm = comm[:15]
	}
	for _, s := range []struct {
		path string
		v    uint64
	}{{"pid", uint64(pid)}, {"tgid", uint64(tgid)}} {
		if err := optSet(o, s.path, s.v); err != nil {
			return nil, err
		}
	}
	if o.Has("comm") {
		if err := o.SetString("comm", comm); err != nil {
			return nil, err
		}
	}
	if uid, err := cred.Get("uid.val"); err == nil {
		if err := optSet(o, "loginuid.val", uid); err != nil {
			return nil, err
		}
	}
	for _, p := range []struct {
		path string
		to   *Object
	}{{"cred", cred}, {"real_cred", cred}, {"nsproxy", ns}} {
		if err := optPtr(o, p.path, p.to); err != nil {
			return nil, err
		}
	}
	return o, nil
}

func (k *Kernel) cred(uid, gid uint32) (*Object, error) {
	o, err := k.Alloc("cred")
	if err != nil {
		return nil, err
	}
	for _, f := range []struct {
		path string
		v    uint32
	}{
		{"uid.val", uid}, {"euid.val", uid}, {"suid.val", uid}, {"fsuid.val", uid},
		{"gid.val", gid}, {"egid.val", gid}, {"sgid.val", gid}, {"fsgid.val", gid},
	} {
		if err := optSet(o, f.path, uint64(f.v)); err != nil {
			return nil, err
		}
	}
	return o, nil
}

func (k *Kernel) nsproxy(t *Task) (*Object, error) {
	o, err := k.Alloc("nsproxy")
	if err != nil {
		return nil, err
	}
	var shared *Object
	for _, m := range nsMembers {
		if !o.Has(m.member) {
			continue
		}
		if m.member == "time_ns_for_children" && shared != nil {
			if err := o.SetPtr(m.member, shared); err != nil {
				return nil, err
			}
			continue
		}
		ns, err := k.Alloc(m.typ)
		if errors.Is(err, ErrNoType) {
			continue
		}
		if err != nil {
			return nil, err
		}
		inum := m.inum
		if m.member == "pid_ns_for_children" && t.NSIno != 0 {
			inum = uint32(t.NSIno)
		}
		if err := optSet(ns, "ns.inum", uint64(inum)); err != nil {
			return nil, err
		}
		if err := optSet(ns, "level", 0); err != nil {
			return nil, err
		}
		if m.member == "time_ns" {
			shared = ns
		}
		if err := o.SetPtr(m.member, ns); err != nil {
			return nil, err
		}
	}
	return o, nil
}

// optSet is Set that skips a member the BTF does not have.
func optSet(o *Object, path string, v uint64) error {
	if err := o.Set(path, v); err != nil && !errors.Is(err, ErrNoMember) {
		return err
	}
	return nil
}

// optPtr is SetPtr that skips a member the BTF does not have.
func optPtr(o *Object, path string, to *Object) error {
	if err := o.SetPtr(path, to); err != nil && !errors.Is(err, ErrNoMember) {
		return err
	}
	return nil
}
