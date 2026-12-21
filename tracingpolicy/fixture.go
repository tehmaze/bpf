package tracingpolicy

import (
	"bytes"
	"errors"
	"io"
	"regexp"
	"strconv"

	"go.yaml.in/yaml/v3"
)

// FixtureAPIVersion and FixtureKind identify an event fixture file.
const (
	// FixtureAPIVersion is the apiVersion of an event fixture document.
	FixtureAPIVersion = "tracing.maze.io/v1alpha1"

	// FixtureKind is the kind of an event fixture document.
	FixtureKind = "TracingEvents"
)

// yamlLine finds the line number in a YAML syntax error.
var yamlLine = regexp.MustCompile(`line (\d+)`)

// ReadFixtures reads a YAML event fixture file: hand-written events, each
// with an optional expectation (Event.Observed). file names the input in
// positions and diagnostics. On failure the error is a Diagnostics; the
// EventSet then holds the events that could be read.
//
// A file holds one or more YAML documents, each of this form:
//
//	apiVersion: tracing.maze.io/v1alpha1
//	kind: TracingEvents
//	processes:                  # optional, named processes to reuse
//	  shell: {binary: /bin/bash, pid: 10, uid: 0}
//	events:
//	- name: cat reads shadow    # optional
//	  kprobe: security_file_permission   # or: tracepoint: syscalls/sys_enter_openat
//	  process: {binary: /usr/bin/cat, pid: 42, uid: 0,
//	            caps: {effective: [CAP_SYS_ADMIN]},
//	            ns: {mnt: host, pid: 4026531836}}
//	  parent: shell             # a name, or a process mapping
//	  ancestors: [/bin/bash, /usr/sbin/sshd]
//	  args:
//	  - file: /etc/shadow
//	  - int: 4
//	  return: {int: -1}
//	  time: 2024-01-02T03:04:05Z
//	  expect: {selector: 1, actions: [Sigkill], posted: true}
//
// Unknown fields, repeated keys and values of the wrong type are reported
// as CodeStructure diagnostics (CodeValue for a value that does not parse,
// CodeRequired for a missing one, CodeEnvelope for a wrong apiVersion or
// kind, CodeAction for an unknown action), each with the position and the
// YAML path, such as "events[3].args[0].fiel".
//
// An event has either kprobe (the function name) or tracepoint
// ("subsystem/event"). Its process, parent and each entry of processes are
// a mapping with these fields, all optional: binary, arguments, cwd, pid,
// tid, nspid (the PID in the process's own PID namespace), uid, exec_id,
// parent_exec_id, pod, pod_namespace, caps, ns, exec_caps and exec_ns. In process and parent a
// string is the name of an entry of processes, and a mapping can start from
// one with use: name and override fields. caps is a mapping of permitted,
// effective and inheritable lists of capability names (CAP_SYS_ADMIN, or
// SYS_ADMIN), or a plain list for the effective set; naming caps makes the
// capabilities known (Process.CapsKnown). ns maps a namespace type (mnt,
// pid, net, uts, ipc, cgroup, user, time, pid_for_children,
// time_for_children) to host, to an inode number, or to {inum: n, host: b}.
// caps and ns are the values at the hook. exec_caps and exec_ns take the
// same forms and are the values recorded at exec, which matchCapabilityChanges
// and matchNamespaceChanges compare them with (Process.ExecCaps and
// Process.ExecNamespaces); without them the baseline is unknown.
//
// ancestors lists the binaries of the parent, grandparent and so on, nearest
// first, as Event.Ancestors holds them; without it, a given parent gives
// the one-entry list of its binary.
//
// Each of args, and return, is a mapping with one value field and an
// optional label:
//
//	int: n, long: n         a signed integer (ValueInt)
//	uint: n, size: n        an unsigned integer (ValueUint)
//	string: s               a string (ValueString)
//	bytes: s                the text s as bytes (ValueBytes)
//	base64: s               bytes given as base64 (ValueBytes)
//	file: p, path: p        a path (ValuePath); or a mapping of path,
//	                        flags and permission
//	sock: {...}, skb: {...} a socket (ValueSock): family, type, protocol,
//	                        state, saddr, daddr, sport, dport
//	sockaddr: {...}         a socket address (ValueSock): family, addr, port
//	                        (Sock.Daddr and Sock.Dport)
//	caps: [...] or {...}    capabilities (ValueCaps), as for a process
//	capability: name|n      one capability (ValueInt: its number; Str its name)
//	other: any              any YAML value (ValueOther), kept as JSON in Raw
//
// Integers take decimal, 0x and 0o forms. Value.Type is the field name.
//
// expect states what the event should produce; without it Event.Observed is
// nil. Its fields, all optional: selector (the index of the deciding
// selector, or none), actions (canonical action names, such as Sigkill or
// Override, matched without regard to case), posted, killed, errno, policy,
// message and tags. posted defaults to true, unless selector is none or
// the actions include NoPost.
func ReadFixtures(data []byte, file string) (*EventSet, error) {
	set := &EventSet{Processes: map[string]*Process{}}
	r := &fixtureReader{file: file}

	dec := yaml.NewDecoder(bytes.NewReader(data))

	for {
		var doc yaml.Node

		err := dec.Decode(&doc)
		if errors.Is(err, io.EOF) {
			break
		}

		if err != nil {
			d := Diagnostic{Code: CodeStructure, Severity: SeverityError, Pos: Pos{File: file}, Message: err.Error()}
			if m := yamlLine.FindStringSubmatch(err.Error()); m != nil {
				d.Pos.Line, _ = strconv.Atoi(m[1])
			}

			r.diags = append(r.diags, d)

			break
		}

		if doc.Kind != yaml.DocumentNode || len(doc.Content) == 0 {
			continue
		}

		root := resolve(doc.Content[0])
		if root.Kind == yaml.ScalarNode && root.Tag == "!!null" {
			continue
		}

		r.document(root, set)
	}

	if len(r.diags) > 0 {
		return set, r.diags
	}

	return set, nil
}
