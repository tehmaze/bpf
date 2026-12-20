package tracingpolicy

import "io"

// ReadExport reads Tetragon's JSON export (one JSON object per line, as
// written by --export-filename or "tetra getevents -o json"). It keeps
// process_kprobe and process_tracepoint events, uses process_exec events to
// fill in each event's parent and ancestors, and skips other event types.
// name names the input in positions and diagnostics.
func ReadExport(r io.Reader, name string) (*EventSet, error) {
	return nil, errNotImplemented
}
