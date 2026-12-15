package main

import (
	"bytes"
	"compress/gzip"
	"io"
	"strings"
	"testing"

	"github.com/klauspost/compress/zstd"
	"github.com/ulikunitz/xz"
)

func TestDecompressReadsEveryFormat(t *testing.T) {
	const text = "the same bytes, whatever the container"
	compress := map[string]func(w io.Writer) io.WriteCloser{
		"xz": func(w io.Writer) io.WriteCloser { x, _ := xz.NewWriter(w); return x },
		"zstd": func(w io.Writer) io.WriteCloser {
			z, _ := zstd.NewWriter(w)
			return z
		},
		"gzip": func(w io.Writer) io.WriteCloser { return gzip.NewWriter(w) },
		"none": func(w io.Writer) io.WriteCloser { return nopWriteCloser{w} },
	}
	for format, mk := range compress {
		t.Run(format, func(t *testing.T) {
			var buf bytes.Buffer
			w := mk(&buf)
			_, _ = io.WriteString(w, text)
			_ = w.Close()
			r, err := decompress(format, &buf)
			if err != nil {
				t.Fatal(err)
			}
			got, err := io.ReadAll(r)
			if err != nil || string(got) != text {
				t.Errorf("read %q, %v", got, err)
			}
			if c, ok := r.(io.Closer); ok {
				if err := c.Close(); err != nil {
					t.Error(err)
				}
			}
		})
	}
}

type nopWriteCloser struct{ io.Writer }

func (nopWriteCloser) Close() error { return nil }

func TestDecompressRejectsWhatItCannotRead(t *testing.T) {
	if _, err := decompress("lz4", strings.NewReader("x")); err == nil {
		t.Error("an unknown format was accepted")
	}
	r, err := decompress("zstd", strings.NewReader("this is not zstd"))
	if err == nil {
		_, err = io.ReadAll(r)
	}
	if err == nil {
		t.Error("garbage was read as zstd")
	}
}
