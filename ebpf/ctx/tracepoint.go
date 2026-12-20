package ctx

// Format is a tracepoint's record layout as tracefs describes it in
// events/<category>/<name>/format.
type Format struct {
	// Category and Name identify the tracepoint ("syscalls",
	// "sys_enter_openat").
	Category, Name string

	// ID is the event ID of the format file.
	ID uint32

	// Fields are the fields of the record, common_* fields first.
	Fields []FormatField
}

// FormatField is one "field:" line of a format file.
type FormatField struct {
	// Decl is the C declaration as written ("const char * filename").
	Decl string

	// Name is the field name ("filename").
	Name string

	// Off and Size place the field in the record; Signed is the signed
	// attribute.
	Off, Size uint32
	Signed    bool
}

// ParseFormat reads a tracefs format file.
func ParseFormat(b []byte) (*Format, error) {
	panic("ctx: ParseFormat not implemented")
}

// Tracepoint is the context of a tracepoint program: one record laid out by
// a [Format], plain memory that the program reads directly.
type Tracepoint struct {
}

// NewTracepoint returns a zeroed record of the format.
func NewTracepoint(f *Format) *Tracepoint {
	panic("ctx: NewTracepoint not implemented")
}

// Set stores v in the named field, truncated to its size. It fails for an
// unknown field.
func (t *Tracepoint) Set(name string, v uint64) error {
	panic("ctx: Tracepoint.Set not implemented")
}
