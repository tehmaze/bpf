package main

import (
	"flag"
	"io"
	"strings"
	"testing"

	"github.com/tehmaze/bpf/internal/transcript"
)

var update = flag.Bool("update", false, "rewrite the transcripts of docs/pages/examples")

// TestWebsiteTranscripts runs the transcripts of the documentation site.
func TestWebsiteTranscripts(t *testing.T) {
	transcript.Check(t, "../../docs/pages/examples", "bpf-verify", func(args []string, out io.Writer) int {
		return run(args, strings.NewReader(""), out, out)
	}, *update)
}
