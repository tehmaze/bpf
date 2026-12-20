package tracingpolicy

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"strconv"
	"strings"
)

// flexU64 and flexI64 decode a protojson integer, which is a JSON number for
// 32-bit fields and a JSON string for 64-bit fields.
type (
	flexU64 uint64
	flexI64 int64
)

func (f *flexU64) UnmarshalJSON(b []byte) error {
	s := strings.Trim(strings.TrimSpace(string(b)), `"`)
	if s == "" || s == "null" {
		return nil
	}

	v, err := strconv.ParseUint(s, 10, 64)
	if err != nil {
		// protojson also writes integral floats such as 1e3.
		fv, ferr := strconv.ParseFloat(s, 64)
		if ferr != nil || fv < 0 || fv != float64(uint64(fv)) {
			return fmt.Errorf("%s is not an unsigned integer", b)
		}

		v = uint64(fv)
	}

	*f = flexU64(v)

	return nil
}

func (f *flexI64) UnmarshalJSON(b []byte) error {
	s := strings.Trim(strings.TrimSpace(string(b)), `"`)
	if s == "" || s == "null" {
		return nil
	}

	v, err := strconv.ParseInt(s, 10, 64)
	if err != nil {
		fv, ferr := strconv.ParseFloat(s, 64)
		if ferr != nil || fv != float64(int64(fv)) {
			return fmt.Errorf("%s is not an integer", b)
		}

		v = int64(fv)
	}

	*f = flexI64(v)

	return nil
}

type wireNamespace struct {
	Inum   flexU64 `json:"inum"`
	IsHost bool    `json:"is_host"`
}

type wireNamespaces struct {
	UTS             *wireNamespace `json:"uts"`
	IPC             *wireNamespace `json:"ipc"`
	Mnt             *wireNamespace `json:"mnt"`
	PID             *wireNamespace `json:"pid"`
	PIDForChildren  *wireNamespace `json:"pid_for_children"`
	Net             *wireNamespace `json:"net"`
	Time            *wireNamespace `json:"time"`
	TimeForChildren *wireNamespace `json:"time_for_children"`
	Cgroup          *wireNamespace `json:"cgroup"`
	User            *wireNamespace `json:"user"`
}

type wireCaps struct {
	Permitted   []string `json:"permitted"`
	Effective   []string `json:"effective"`
	Inheritable []string `json:"inheritable"`
}

type wireProcess struct {
	ExecID       string  `json:"exec_id"`
	PID          flexU64 `json:"pid"`
	TID          flexU64 `json:"tid"`
	UID          flexU64 `json:"uid"`
	Cwd          string  `json:"cwd"`
	Binary       string  `json:"binary"`
	Arguments    string  `json:"arguments"`
	ParentExecID string  `json:"parent_exec_id"`
	Pod          *struct {
		Namespace string `json:"namespace"`
		Name      string `json:"name"`
		Container *struct {
			PID flexU64 `json:"pid"`
		} `json:"container"`
	} `json:"pod"`
	Cap                *wireCaps       `json:"cap"`
	NS                 *wireNamespaces `json:"ns"`
	ProcessCredentials *struct {
		UID  *flexU64  `json:"uid"`
		Caps *wireCaps `json:"caps"`
	} `json:"process_credentials"`
}

func (w *wireProcess) process() Process {
	p := Process{
		ExecID:       w.ExecID,
		ParentExecID: w.ParentExecID,
		PID:          uint32(w.PID), //nolint:gosec // Tetragon's pid is a uint32.
		TID:          uint32(w.TID), //nolint:gosec // as above.
		UID:          uint32(w.UID), //nolint:gosec // as above.
		Binary:       w.Binary,
		Arguments:    w.Arguments,
		Cwd:          w.Cwd,
	}

	if w.Pod != nil {
		p.Pod, p.PodNamespace = w.Pod.Name, w.Pod.Namespace
		if w.Pod.Container != nil {
			p.NSPID = uint32(w.Pod.Container.PID) //nolint:gosec // as above.
		}
	}

	if w.Cap != nil {
		p.Caps, p.CapsKnown = w.Cap.capabilities(), true
	}

	if pc := w.ProcessCredentials; pc != nil {
		if pc.UID != nil {
			p.UID = uint32(*pc.UID) //nolint:gosec // as above.
		}

		if pc.Caps != nil && !p.CapsKnown {
			p.Caps, p.CapsKnown = pc.Caps.capabilities(), true
		}
	}

	if w.NS != nil {
		p.Namespaces = w.NS.namespaces()
	}

	return p
}

func (c *wireCaps) capabilities() Capabilities {
	return Capabilities{
		Permitted:   normalizeCaps(c.Permitted),
		Effective:   normalizeCaps(c.Effective),
		Inheritable: normalizeCaps(c.Inheritable),
	}
}

func (n *wireNamespaces) namespaces() map[string]Namespace {
	m := map[string]Namespace{}

	for name, ns := range map[string]*wireNamespace{
		"uts": n.UTS, "ipc": n.IPC, "mnt": n.Mnt, "pid": n.PID,
		"pid_for_children": n.PIDForChildren, "net": n.Net, "time": n.Time,
		"time_for_children": n.TimeForChildren, "cgroup": n.Cgroup, "user": n.User,
	} {
		if ns != nil {
			m[name] = Namespace{Inum: uint32(ns.Inum), IsHost: ns.IsHost} //nolint:gosec // Tetragon's inum is a uint32.
		}
	}

	if len(m) == 0 {
		return nil
	}

	return m
}

// decodeArg decodes one KprobeArgument into a Value. The argument object has
// one key for the set oneof member, plus an optional label.
func decodeArg(raw json.RawMessage) (Value, error) {
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(raw, &fields); err != nil {
		return Value{}, fmt.Errorf("argument is not an object: %w", err)
	}

	var buf bytes.Buffer
	if err := json.Compact(&buf, raw); err != nil {
		return Value{}, err
	}

	v := Value{Kind: ValueOther, Raw: buf.Bytes()}

	if l, ok := fields["label"]; ok {
		if err := json.Unmarshal(l, &v.Label); err != nil {
			return Value{}, fmt.Errorf("label: %w", err)
		}

		delete(fields, "label")
	}

	// One key is expected; if more are present the first in alphabetical
	// order wins, so the result is stable.
	if key := stableKey(fields); key != "" {
		if err := fillArg(&v, key, fields[key]); err != nil {
			return Value{}, fmt.Errorf("%s: %w", key, err)
		}
	}

	return v, nil
}

func stableKey(fields map[string]json.RawMessage) string {
	best := ""

	for k := range fields {
		if best == "" || k < best {
			best = k
		}
	}

	return best
}

func fillArg(v *Value, key string, val json.RawMessage) error {
	v.Type = strings.TrimSuffix(key, "_arg")

	switch key {
	case "int_arg", "long_arg":
		var n flexI64
		if err := json.Unmarshal(val, &n); err != nil {
			return err
		}

		v.Kind, v.Int = ValueInt, int64(n)
	case "uint_arg", "size_arg":
		var n flexU64
		if err := json.Unmarshal(val, &n); err != nil {
			return err
		}

		v.Kind, v.Uint = ValueUint, uint64(n)
	case "string_arg":
		return fillString(v, val)
	case "bytes_arg":
		b, err := decodeBytes(val)
		if err != nil {
			return err
		}

		v.Kind, v.Bytes = ValueBytes, b
	case "truncated_bytes_arg":
		var t struct {
			Bytes    string  `json:"bytes_arg"`
			OrigSize flexU64 `json:"orig_size"`
		}

		if err := json.Unmarshal(val, &t); err != nil {
			return err
		}

		b, err := decodeBytes(mustJSONString(t.Bytes))
		if err != nil {
			return err
		}

		v.Kind, v.Bytes, v.Uint = ValueBytes, b, uint64(t.OrigSize)
	case "file_arg", "path_arg", "linux_binprm_arg":
		var p struct {
			Path       string `json:"path"`
			Flags      string `json:"flags"`
			Permission string `json:"permission"`
		}

		if err := json.Unmarshal(val, &p); err != nil {
			return err
		}

		v.Kind, v.Str, v.Flags, v.Permission = ValuePath, p.Path, p.Flags, p.Permission
	case "sock_arg":
		return fillSock(v, val, false)
	case "skb_arg":
		return fillSock(v, val, true)
	case "sockaddr_arg":
		var s struct {
			Family string  `json:"family"`
			Addr   string  `json:"addr"`
			Port   flexU64 `json:"port"`
		}

		if err := json.Unmarshal(val, &s); err != nil {
			return err
		}

		v.Kind = ValueSock
		v.Sock = &Sock{Family: s.Family, Daddr: s.Addr, Dport: uint32(s.Port)} //nolint:gosec // a port.
	case "sockaddrun_arg":
		var s struct {
			Path string `json:"path"`
		}

		if err := json.Unmarshal(val, &s); err != nil {
			return err
		}

		v.Str = s.Path
	case "cred_arg":
		var c wireCaps
		if err := json.Unmarshal(val, &c); err != nil {
			return err
		}

		caps := c.capabilities()
		v.Kind, v.Caps = ValueCaps, &caps
	case "process_credentials_arg":
		var c struct {
			Caps *wireCaps `json:"caps"`
		}

		if err := json.Unmarshal(val, &c); err != nil {
			return err
		}

		v.Kind = ValueCaps

		caps := Capabilities{}
		if c.Caps != nil {
			caps = c.Caps.capabilities()
		}

		v.Caps = &caps
	case "kernel_cap_t_arg", "cap_inheritable_arg", "cap_permitted_arg", "cap_effective_arg":
		return fillCapMask(v, key, val)
	case "capability_arg":
		var c struct {
			Value flexI64 `json:"value"`
			Name  string  `json:"name"`
		}

		if err := json.Unmarshal(val, &c); err != nil {
			return err
		}

		v.Kind, v.Int, v.Str = ValueInt, int64(c.Value), normalizeCap(c.Name)
	case "bpf_cmd_arg":
		return fillString(v, val)
	case "net_dev_arg":
		var n struct {
			Name string `json:"name"`
		}

		if err := json.Unmarshal(val, &n); err != nil {
			return err
		}

		v.Kind, v.Str = ValueString, n.Name
	case "syscall_id":
		var s struct {
			ID  flexU64 `json:"id"`
			ABI string  `json:"abi"`
		}

		if err := json.Unmarshal(val, &s); err != nil {
			return err
		}

		v.Kind, v.Uint, v.Str = ValueUint, uint64(s.ID), s.ABI
	}

	return nil
}

func fillString(v *Value, val json.RawMessage) error {
	var s string
	if err := json.Unmarshal(val, &s); err != nil {
		return err
	}

	v.Kind, v.Str = ValueString, s

	return nil
}

func fillSock(v *Value, val json.RawMessage, skb bool) error {
	var s struct {
		Family   string  `json:"family"`
		Type     string  `json:"type"`
		Protocol string  `json:"protocol"`
		State    string  `json:"state"`
		Saddr    string  `json:"saddr"`
		Daddr    string  `json:"daddr"`
		Sport    flexU64 `json:"sport"`
		Dport    flexU64 `json:"dport"`
	}

	if err := json.Unmarshal(val, &s); err != nil {
		return err
	}

	v.Kind = ValueSock
	v.Sock = &Sock{
		Family: s.Family, Type: s.Type, Protocol: s.Protocol, State: s.State,
		Saddr: s.Saddr, Daddr: s.Daddr,
		Sport: uint32(s.Sport), Dport: uint32(s.Dport), //nolint:gosec // ports.
	}

	return nil
}

func fillCapMask(v *Value, key string, val json.RawMessage) error {
	var s string
	if err := json.Unmarshal(val, &s); err != nil {
		return err
	}

	v.Kind, v.Str = ValueCaps, s

	mask, ok := parseHexMask(s)
	if !ok {
		v.Caps = &Capabilities{}

		return nil
	}

	v.Uint = mask

	names := capsFromMask(mask)

	c := Capabilities{}

	switch key {
	case "cap_inheritable_arg":
		c.Inheritable = names
	case "cap_permitted_arg":
		c.Permitted = names
	default:
		c.Effective = names
	}

	v.Caps = &c

	return nil
}

// decodeBytes decodes the base64 of a protojson bytes field.
func decodeBytes(val json.RawMessage) ([]byte, error) {
	var s string
	if err := json.Unmarshal(val, &s); err != nil {
		return nil, err
	}

	for _, enc := range []*base64.Encoding{
		base64.StdEncoding, base64.RawStdEncoding, base64.URLEncoding, base64.RawURLEncoding,
	} {
		if b, err := enc.DecodeString(s); err == nil {
			if len(b) == 0 {
				b = nil
			}

			return b, nil
		}
	}

	return nil, fmt.Errorf("not base64")
}

func mustJSONString(s string) json.RawMessage {
	b, _ := json.Marshal(s)

	return b
}
