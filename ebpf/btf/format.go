package btf

import (
	"strconv"
	"strings"
)

// maxFormatDepth bounds how far Format follows references, which stops a
// cycle in damaged BTF.
const maxFormatDepth = 32

// Format renders type id as C, such as "struct task_struct *" or
// "int (*)(void *, long)", for diagnostics and verifier messages.
//
// It renders the type as a C abstract declarator: the base type, a space and
// the pointer, array and function parts, as in "char *[4]" or
// "int (*)[16]". A FUNC renders as a declaration with its name, "int f(void)",
// and a VAR as the variable's declaration. Anonymous structs, unions and
// enums render as "struct {...}", and a type that does not resolve as
// "?(id)". Format is not a C dumper: members and enumerators are not listed.
func (b *Spec) Format(id uint32) string {
	var sb strings.Builder
	b.format(&sb, id, "", 0)
	return sb.String()
}

// format writes the declaration of type id with decl, the declarator built
// so far, in place of the name.
func (b *Spec) format(sb *strings.Builder, id uint32, decl string, depth int) {
	base, decl := b.declarator(id, decl, depth)
	sb.WriteString(base)
	if decl != "" {
		if base != "" {
			sb.WriteByte(' ')
		}
		sb.WriteString(decl)
	}
}

// declarator walks from id down to its base type, wrapping decl in the
// pointer, array and function syntax it passes. It returns the base type
// text and the finished declarator.
func (b *Spec) declarator(id uint32, decl string, depth int) (string, string) {
	t := b.Type(id)
	if t == nil {
		return "?(" + strconv.FormatUint(uint64(id), 10) + ")", decl
	}
	if depth > maxFormatDepth {
		return "...", decl
	}
	depth++
	switch t.Kind {
	case KindVoid:
		return "void", decl
	case KindInt, KindFloat, KindTypedef:
		return orAnon(t.Name, "?"), decl
	case KindStruct:
		return tagged("struct", t.Name), decl
	case KindUnion:
		return tagged("union", t.Name), decl
	case KindEnum, KindEnum64:
		return tagged("enum", t.Name), decl
	case KindFwd:
		if t.KindFlag {
			return tagged("union", t.Name), decl
		}
		return tagged("struct", t.Name), decl
	case KindPtr:
		return b.declarator(t.Ref, "*"+decl, depth)
	case KindArray:
		return b.declarator(t.Ref, paren(decl)+"["+strconv.FormatUint(uint64(t.Nelems), 10)+"]", depth)
	case KindConst, KindVolatile, KindRestrict:
		q := qualifier(t.Kind)
		// A qualified pointer qualifies the pointer: "char *const". Any
		// other base type takes the qualifier in front.
		if p := b.skipTags(t.Ref); p != nil && p.Kind == KindPtr {
			if decl != "" {
				q += " "
			}
			return b.declarator(t.Ref, q+decl, depth)
		}
		base, d := b.declarator(t.Ref, decl, depth)
		return q + " " + base, d
	case KindTypeTag:
		return b.declarator(t.Ref, decl, depth)
	case KindFuncProto:
		return b.proto(t, decl, depth)
	case KindFunc:
		p := b.Type(t.Ref)
		if p == nil || p.Kind != KindFuncProto {
			return "?(" + strconv.FormatUint(uint64(t.Ref), 10) + ")", t.Name
		}
		// A function's own name is the declarator, without parentheses.
		return b.protoNamed(p, t.Name, depth)
	case KindVar:
		return b.declarator(t.Ref, t.Name, depth)
	case KindDatasec:
		return "datasec " + orAnon(t.Name, "{...}"), decl
	case KindDeclTag:
		return "decl_tag " + strconv.Quote(t.Name), decl
	}
	return "?(" + strconv.FormatUint(uint64(id), 10) + ")", decl
}

// skipTags follows TYPE_TAG links, which do not change how a type reads.
func (b *Spec) skipTags(id uint32) *Type {
	for range maxFormatDepth {
		t := b.Type(id)
		if t == nil || t.Kind != KindTypeTag {
			return t
		}
		id = t.Ref
	}
	return nil
}

// proto renders a FUNC_PROTO used as a type: a pointer to it needs the
// parentheses of "int (*)(void)".
func (b *Spec) proto(t *Type, decl string, depth int) (string, string) {
	return b.protoNamed(t, paren(decl), depth)
}

// protoNamed renders t's return type around decl followed by the parameter
// list.
func (b *Spec) protoNamed(t *Type, decl string, depth int) (string, string) {
	var sb strings.Builder
	for i, p := range t.Params {
		if i > 0 {
			sb.WriteString(", ")
		}
		if p.Type == 0 && p.Name == "" && i == len(t.Params)-1 {
			sb.WriteString("...") // a variadic marker
			continue
		}
		b.format(&sb, p.Type, "", depth)
	}
	params := sb.String()
	if params == "" {
		params = "void"
	}
	return b.declarator(t.Ref, decl+"("+params+")", depth)
}

// paren wraps a declarator that starts with a pointer, since "*[4]" would
// bind the other way round.
func paren(decl string) string {
	if strings.HasPrefix(decl, "*") {
		return "(" + decl + ")"
	}
	return decl
}

func qualifier(k Kind) string {
	switch k {
	case KindConst:
		return "const"
	case KindVolatile:
		return "volatile"
	}
	return "restrict"
}

// tagged spells "struct name", or "struct {...}" for an anonymous type.
func tagged(kw, name string) string {
	return kw + " " + orAnon(name, "{...}")
}

func orAnon(name, anon string) string {
	if name == "" {
		return anon
	}
	return name
}
