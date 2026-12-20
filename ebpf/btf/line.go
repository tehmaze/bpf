package btf

import "sort"

// Line is a line_info record with its strings resolved, as a linked program
// carries it.
type Line struct {
	// Insn is the index, in 8-byte instruction slots of the linked program,
	// of the first instruction the line covers.
	Insn int

	// File is the source file name as the compiler recorded it.
	File string

	// Source is the text of the source line, without its line break.
	Source string

	// Line and Column are the 1-based position in File; Column is 0 when the
	// compiler did not record it.
	Line, Column uint32
}

// LineTable is the line information of one linked program, sorted by Insn.
type LineTable []Line

// Lookup returns the line that covers instruction slot insn: the last entry
// whose Insn is at or before it. It reports false when insn comes before the
// first entry or the table is empty.
func (lt LineTable) Lookup(insn int) (Line, bool) {
	i := sort.Search(len(lt), func(i int) bool { return lt[i].Insn > insn })
	if i == 0 {
		return Line{}, false
	}
	return lt[i-1], true
}

// Lines resolves raw line_info records whose InsnOff is in instruction
// slots against the strings of b.
func (b *Spec) Lines(recs []LineInfo) (LineTable, error) {
	out := make(LineTable, 0, len(recs))
	for _, r := range recs {
		file, err := b.StringAt(r.FileNameOff)
		if err != nil {
			return nil, err
		}
		src, err := b.StringAt(r.LineOff)
		if err != nil {
			return nil, err
		}
		out = append(out, Line{Insn: int(r.InsnOff), File: file, Source: src, Line: r.LineCol >> 10, Column: r.LineCol & 0x3ff})
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i].Insn < out[j].Insn })
	return out, nil
}
