package loadcheck

import (
	"debug/elf"
	"encoding/binary"
	"errors"
	"fmt"
	"slices"

	"github.com/tehmaze/bpf"
	"github.com/tehmaze/bpf/ebpf/btf"
)

// BTF kinds that the fixup looks at (include/uapi/linux/btf.h).
const (
	btfKindInt      = 1
	btfKindArray    = 3
	btfKindStruct   = 4
	btfKindUnion    = 5
	btfKindEnum     = 6
	btfKindFunc     = 12
	btfKindFuncProt = 13
	btfKindVar      = 14
	btfKindDatasec  = 15
	btfKindDeclTag  = 17
	btfKindTypeTag  = 18
	btfKindConst    = 10
	btfKindEnum64   = 19

	btfLinkageGlobal = 1
	btfLinkageExtern = 2

	btfHeaderMagic = 0xeb9f
)

func isAlnum(c byte) bool {
	return c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9'
}

// DatasecLayout says where a data section puts its variables: the size of
// the section and the offset of each variable by name. ok is false for a
// section that the object file does not have.
type DatasecLayout func(section string) (size uint32, offsets map[string]uint32, ok bool)

// btfType is where a type of a blob starts, for the fixup.
type btfType struct {
	pos, kind, vlen int
	name            string
}

// btfTypes indexes the types of a blob (type id 1 is element 0). The types
// slice of the result aliases blob.
func btfTypes(blob []byte) (types []byte, index []btfType, err error) {
	return splitBTFTypes(blob, 0)
}

// splitBTFTypes is btfTypes for split BTF, such as a kernel module's, whose
// string offsets from strBase on are in its own string section and below
// strBase in its base's (the names of those are left empty). Type ids
// continue after the base's: id base+1 is element 0.
func splitBTFTypes(blob []byte, strBase uint32) (types []byte, index []btfType, err error) {
	le := binary.LittleEndian
	if len(blob) < 24 || le.Uint16(blob) != btfHeaderMagic {
		return nil, nil, errors.New("not a little-endian BTF blob")
	}
	hdrLen, typeOff, typeLen, strOff, strLen := le.Uint32(blob[4:]), le.Uint32(blob[8:]), le.Uint32(blob[12:]), le.Uint32(blob[16:]), le.Uint32(blob[20:])
	if uint64(hdrLen)+uint64(typeOff)+uint64(typeLen) > uint64(len(blob)) || uint64(hdrLen)+uint64(strOff)+uint64(strLen) > uint64(len(blob)) {
		return nil, nil, errors.New("BTF sections exceed the blob")
	}
	types = blob[hdrLen+typeOff : hdrLen+typeOff+typeLen]
	strs := blob[hdrLen+strOff : hdrLen+strOff+strLen]
	str := func(off uint32) string {
		if off < strBase {
			return ""
		}
		off -= strBase
		if int(off) >= len(strs) {
			return ""
		}
		end := int(off)
		for end < len(strs) && strs[end] != 0 {
			end++
		}
		return string(strs[off:end])
	}
	for pos := 0; pos < len(types); {
		if pos+12 > len(types) {
			return nil, nil, fmt.Errorf("truncated type at %d", pos)
		}
		info := le.Uint32(types[pos+4:])
		kind, vlen := int(info>>24&0x1f), int(info&0xffff)
		extra := 0
		switch kind {
		case btfKindInt, btfKindVar, btfKindDeclTag:
			extra = 4
		case btfKindArray:
			extra = 12
		case btfKindStruct, btfKindUnion, btfKindEnum64, btfKindDatasec:
			extra = 12 * vlen
		case btfKindEnum, btfKindFuncProt:
			extra = 8 * vlen
		}
		if pos+12+extra > len(types) {
			return nil, nil, fmt.Errorf("truncated type body at %d", pos)
		}
		index = append(index, btfType{pos: pos, kind: kind, vlen: vlen, name: str(le.Uint32(types[pos:]))})
		pos += 12 + extra
	}
	return types, index, nil
}

// FixupBTF does what libbpf does before it hands the BTF of an object
// to the kernel (btf_fixup_datasec and the extern fix-ups of
// bpf_object__resolve_externs): the compiler leaves the size of every DATASEC
// and the offset of its variables at 0, which the kernel refuses. It sets
// both from layout, orders the variables by offset, and turns extern
// variables and functions into global ones, turns the decl tags, type tags and
// signed enums that kernels before 5.17 and 6.0 lack into plain types, and drops the extern functions
// from the sections (the kernel takes variables only). For a section that layout does
// not know, the variables are laid out one after the other. The blob is
// modified in place, and the result is longer than it when parameters needed a
// name.
func FixupBTF(blob []byte, layout DatasecLayout, kernel bpf.KernelVersion) ([]byte, error) {
	noTags := !kernel.AtLeast(bpf.KernelVersion{Major: 5, Minor: 17})
	noSignedEnums := !kernel.AtLeast(bpf.KernelVersion{Major: 6, Minor: 0})
	le := binary.LittleEndian
	blob = slices.Grow(blob, 4) // the appends below must not move the blob
	types, index, err := btfTypes(blob)
	if err != nil {
		return nil, err
	}
	// The kernel wants every parameter of a function to have a name, which
	// clang leaves out for the extern kfuncs and the unnamed parameters of
	// naked functions: libbpf names them. The string goes to the end of the
	// string section, which is the end of the blob.
	argName := uint32(0)
	for _, t := range index {
		if t.kind != btfKindFuncProt {
			continue
		}
		for i := range t.vlen {
			p := types[t.pos+12+8*i:]
			if le.Uint32(p) != 0 || le.Uint32(p[4:]) == 0 {
				continue
			}
			if argName == 0 {
				strLen := le.Uint32(blob[20:])
				argName = strLen
				blob = append(blob, "arg\x00"...)
				le.PutUint32(blob[20:], strLen+4)
			}
			le.PutUint32(p, argName)
		}
	}
	if noTags {
		// A kernel before 5.17 does not know decl tags and type tags:
		// libbpf turns a decl tag into a one-byte int, named like the tag
		// with its odd characters replaced, and a type tag into a const.
		strOff := le.Uint32(blob[4:]) + le.Uint32(blob[16:])
		for _, t := range index {
			switch t.kind {
			case btfKindDeclTag:
				name := blob[strOff+le.Uint32(types[t.pos:]):]
				for i := 0; i < len(name) && name[i] != 0; i++ {
					if !isAlnum(name[i]) {
						name[i] = '_'
					}
				}
				le.PutUint32(types[t.pos+4:], btfKindInt<<24)
				le.PutUint32(types[t.pos+8:], 1)
				le.PutUint32(types[t.pos+12:], 8) // an unsigned 8-bit integer
			case btfKindTypeTag:
				le.PutUint32(types[t.pos:], 0)
				le.PutUint32(types[t.pos+4:], btfKindConst<<24)
			}
		}
	}
	if noSignedEnums {
		// The signed flag of an enum is 6.0, with enum64: clear it.
		for _, t := range index {
			if t.kind == btfKindEnum {
				info := le.Uint32(types[t.pos+4:])
				le.PutUint32(types[t.pos+4:], info&^(1<<31))
			}
		}
	}
	for _, t := range index {
		switch t.kind {
		case btfKindFunc:
			if t.vlen == btfLinkageExtern {
				info := le.Uint32(types[t.pos+4:])
				le.PutUint32(types[t.pos+4:], info&^0xffff|btfLinkageGlobal)
			}
		case btfKindVar:
			if le.Uint32(types[t.pos+12:]) == btfLinkageExtern {
				le.PutUint32(types[t.pos+12:], btfLinkageGlobal)
			}
		}
	}
	type cut struct{ from, to int } // bytes of the type section to remove
	var cuts []cut
	for _, t := range index {
		if t.kind != btfKindDatasec {
			continue
		}
		size, offs, known := layout(t.name)
		type entry struct{ typ, off, size uint32 }
		var entries []entry
		var next uint32
		for i := range t.vlen {
			e := types[t.pos+12+12*i:]
			typ, vsize := le.Uint32(e), le.Uint32(e[8:])
			if typ == 0 || int(typ) > len(index) {
				return nil, fmt.Errorf("DATASEC %s: variable type %d", t.name, typ)
			}
			if index[typ-1].kind == btfKindFunc {
				// The kernel takes variables only: an extern function
				// (a kfunc) is left out of the section.
				continue
			}
			off, ok := offs[index[typ-1].name]
			if !known || !ok {
				off = next
			}
			entries = append(entries, entry{typ, off, vsize})
			next = (off + vsize + 7) &^ 7
		}
		if len(entries) < t.vlen {
			info := le.Uint32(types[t.pos+4:])
			le.PutUint32(types[t.pos+4:], info&^0xffff|uint32(len(entries)))
			cuts = append(cuts, cut{t.pos + 12 + 12*len(entries), t.pos + 12 + 12*t.vlen})
		}
		if len(entries) == 0 {
			// A section without variables is no section: some kernels
			// refuse it. Keep the type id with a const of the first type.
			le.PutUint32(types[t.pos:], 0)
			le.PutUint32(types[t.pos+4:], btfKindConst<<24)
			le.PutUint32(types[t.pos+8:], 1)
			continue
		}
		slices.SortStableFunc(entries, func(a, b entry) int { return int(a.off) - int(b.off) })
		end := uint32(0)
		for i, e := range entries {
			p := types[t.pos+12+12*i:]
			le.PutUint32(p, e.typ)
			le.PutUint32(p[4:], e.off)
			le.PutUint32(p[8:], e.size)
			end = max(end, e.off+e.size)
		}
		if !known || size < end {
			size = max(end, 1)
		}
		le.PutUint32(types[t.pos+8:], size)
	}
	if len(cuts) == 0 {
		return blob, nil
	}
	// Remove the entries that were left out. Type ids count types, not
	// bytes, so they stay as they are.
	hdrLen, typeOff, strOff := le.Uint32(blob[4:]), le.Uint32(blob[8:]), le.Uint32(blob[16:])
	var kept []byte
	from := 0
	for _, c := range cuts {
		kept = append(kept, types[from:c.from]...)
		from = c.to
	}
	kept = append(kept, types[from:]...)
	out := slices.Clone(blob[:hdrLen+typeOff])
	out = append(out, kept...)
	out = append(out, blob[hdrLen+strOff:]...)
	le.PutUint32(out[12:], uint32(len(kept)))
	le.PutUint32(out[16:], typeOff+uint32(len(kept)))
	return out, nil
}

// ELFLayout reads the layout of the data sections from the object file: the
// size of each section and the symbols in it.
func ELFLayout(path string) (DatasecLayout, error) {
	f, err := elf.Open(path)
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	syms, err := f.Symbols()
	if err != nil && !errors.Is(err, elf.ErrNoSymbols) {
		return nil, err
	}
	type section struct {
		size uint32
		offs map[string]uint32
	}
	secs := map[string]*section{}
	for i, s := range f.Sections {
		sec := &section{size: uint32(s.Size), offs: map[string]uint32{}}
		secs[s.Name] = sec
		for _, sym := range syms {
			if int(sym.Section) == i && sym.Name != "" {
				sec.offs[sym.Name] = uint32(sym.Value)
			}
		}
	}
	return func(name string) (uint32, map[string]uint32, bool) {
		s, ok := secs[name]
		if !ok {
			return 0, nil, false
		}
		return s.size, s.offs, true
	}, nil
}

// StaticFuncs makes static, in place, the global functions of blob whose FUNC
// in spec is static. blob holds the types of spec under the same ids, such as
// [btf.Spec.Raw] or the result of [FixupBTF] on it: ebpf/object changes the
// linkage of the hidden subprograms and of the bodies it links in only in its
// types, not in the bytes.
func StaticFuncs(blob []byte, spec *btf.Spec) error {
	types, index, err := btfTypes(blob)
	if err != nil {
		return err
	}
	le := binary.LittleEndian
	for i, t := range index {
		if t.kind != btfKindFunc || t.vlen != btfLinkageGlobal {
			continue
		}
		if f := spec.Type(uint32(i + 1)); f != nil && f.Linkage == btf.LinkageStatic { //nolint:gosec // a type id
			info := le.Uint32(types[t.pos+4:])
			le.PutUint32(types[t.pos+4:], info&^0xffff)
		}
	}
	return nil
}

// BTFSanitize says which functions of an object's BTF are to be sent to the
// kernel as static (BTF_FUNC_STATIC) functions.
type BTFSanitize struct {
	// AllStatic is for a kernel whose BTF loader refuses global functions,
	// which is every kernel before 5.6: libbpf sends them as static there.
	AllStatic bool

	// Static, when set, names more functions to send as static. The verifier
	// checks the arguments of a global function against its BTF prototype and
	// takes a static one as part of its caller.
	Static func(name string) bool
}

// SanitizeBTF changes the linkage of the functions of blob as o says, in
// place. A function that is not global is left as it is.
func SanitizeBTF(blob []byte, o BTFSanitize) error {
	types, index, err := btfTypes(blob)
	if err != nil {
		return err
	}
	le := binary.LittleEndian
	for _, t := range index {
		if t.kind != btfKindFunc || t.vlen != btfLinkageGlobal {
			continue
		}
		if o.AllStatic || (o.Static != nil && o.Static(t.name)) {
			info := le.Uint32(types[t.pos+4:])
			le.PutUint32(types[t.pos+4:], info&^0xffff)
		}
	}
	return nil
}
