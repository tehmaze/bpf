package vmrun

import (
	"bufio"
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"strconv"
	"strings"
)

// The host and the guest init talk over the serial console. Everything the
// guest says on purpose starts a line with Marker, so it can be told from
// kernel messages and test output, which are logged but otherwise ignored.
//
//	@@VMRUN START <uname -r>
//	@@VMRUN FILE <name> <size> <sha256>
//	@@VMRUN DATA <base64, at most 76 characters>     (repeated)
//	@@VMRUN END <name>
//	@@VMRUN EXIT <code> <message>
//
// A serial console is slow and unauthenticated but needs nothing from the
// kernel beyond a 16550 UART, which every ci-kernels image has. The size and
// digest in FILE catch truncation and interleaved kernel messages. The guest
// sends FILE frames over a second UART (ttyS1) where it has one, because
// kernel messages on the console (an RCU stall warning, "serial8250: too much
// work for irq4") can land in the middle of a DATA line; Console.Merge joins
// what the two ports carried.
const Marker = "@@VMRUN"

// SpecPath is where the host puts the Spec inside the initramfs.
const SpecPath = "/vmrun.json"

// Spec tells the guest init what to run.
type Spec struct {
	// Argv is the command line; Argv[0] is the path of the binary inside the
	// guest.
	Argv []string `json:"argv"`

	// Dir is the working directory of the command; empty means "/".
	Dir string `json:"dir,omitempty"`

	// Env is the environment of the command, as KEY=VALUE.
	Env []string `json:"env,omitempty"`

	// Files lists guest paths sent back to the host after the command ends.
	Files []string `json:"files,omitempty"`

	// Dirs lists guest directories whose regular files are sent back too,
	// each under its own path.
	Dirs []string `json:"dirs,omitempty"`
}

// Frame writes a file to w in the console framing.
func Frame(w io.Writer, name string, data []byte) error {
	sum := sha256.Sum256(data)
	var b bytes.Buffer
	fmt.Fprintf(&b, "\n%s FILE %s %d %s\n", Marker, name, len(data), hex.EncodeToString(sum[:]))
	enc := base64.StdEncoding.EncodeToString(data)
	for len(enc) > 0 {
		n := min(76, len(enc))
		fmt.Fprintf(&b, "%s DATA %s\n", Marker, enc[:n])
		enc = enc[n:]
	}
	fmt.Fprintf(&b, "%s END %s\n", Marker, name)
	_, err := w.Write(b.Bytes())
	return err
}

// Console is what the host recovered from one guest console log.
type Console struct {
	// Release is the guest kernel release, from the START line.
	Release string

	// Started reports that the guest init got as far as START.
	Started bool

	// Files holds the returned files by guest name.
	Files map[string][]byte

	// FileErrors holds a problem per file that arrived damaged.
	FileErrors map[string]string

	// Exited reports that an EXIT line arrived.
	Exited bool

	// ExitCode is the command's exit status, valid if Exited.
	ExitCode int

	// ExitMessage is the free text of the EXIT line, e.g. a signal.
	ExitMessage string
}

// ParseConsole extracts the framed messages from a console log.
func ParseConsole(r io.Reader) (*Console, error) {
	c := &Console{Files: map[string][]byte{}, FileErrors: map[string]string{}}
	var (
		cur     string
		size    int
		sum     string
		data    strings.Builder
		inFrame bool
	)
	br := bufio.NewReaderSize(r, 1<<16)
	for {
		line, err := br.ReadString('\n')
		if line != "" {
			line = strings.TrimRight(line, "\r\n")
			if rest, ok := strings.CutPrefix(line, Marker+" "); ok {
				verb, arg, _ := strings.Cut(rest, " ")
				switch verb {
				case "START":
					c.Started = true
					c.Release = strings.TrimSpace(arg)
				case "FILE":
					f := strings.Fields(arg)
					inFrame = false
					if len(f) != 3 {
						break
					}
					n, perr := strconv.Atoi(f[1])
					if perr != nil || n < 0 {
						break
					}
					cur, size, sum = f[0], n, f[2]
					data.Reset()
					inFrame = true
				case "DATA":
					if inFrame {
						data.WriteString(strings.TrimSpace(arg))
					}
				case "END":
					if inFrame && strings.TrimSpace(arg) == cur {
						c.finishFile(cur, size, sum, data.String())
					}
					inFrame = false
				case "EXIT":
					code, msg, _ := strings.Cut(arg, " ")
					if n, perr := strconv.Atoi(code); perr == nil {
						c.Exited, c.ExitCode, c.ExitMessage = true, n, strings.TrimSpace(msg)
					}
				}
			}
		}
		if err != nil {
			if errors.Is(err, io.EOF) {
				return c, nil
			}
			return c, err
		}
	}
}

// Merge adds the files that d carried, such as the frames of the second
// serial port, to c. An intact copy of a file wins over a damaged one.
func (c *Console) Merge(d *Console) {
	if d == nil {
		return
	}
	for name, raw := range d.Files {
		c.Files[name] = raw
		delete(c.FileErrors, name)
	}
	for name, msg := range d.FileErrors {
		if _, ok := c.Files[name]; !ok {
			c.FileErrors[name] = msg
		}
	}
}

func (c *Console) finishFile(name string, size int, sum, enc string) {
	raw, err := base64.StdEncoding.DecodeString(enc)
	switch {
	case err != nil:
		c.FileErrors[name] = "bad base64: " + err.Error()
		return
	case len(raw) != size:
		c.FileErrors[name] = fmt.Sprintf("size %d, announced %d", len(raw), size)
		return
	}
	got := sha256.Sum256(raw)
	if hex.EncodeToString(got[:]) != sum {
		c.FileErrors[name] = "sha256 mismatch"
		return
	}
	c.Files[name] = raw
}
