//go:build !(linux && (amd64 || arm64))

package workload

import (
	"fmt"
	"io"
)

// Main runs the helper; it needs linux/amd64 or linux/arm64.
func Main(args []string, stdout, stderr io.Writer) int {
	_, _ = fmt.Fprintln(stderr, "tvw: linux/amd64 and linux/arm64 only")
	return 2
}
