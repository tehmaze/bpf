package main

import (
	"io"

	"github.com/klauspost/compress/zstd"
	"github.com/ulikunitz/xz"

	"github.com/tehmaze/bpf/internal/harness/distro"
)

// decompress adds xz and zstd to what the library's standard-library
// decompressors read. zstd readers are closers: callers close them.
func decompress(format string, r io.Reader) (io.Reader, error) {
	switch format {
	case "xz":
		return xz.NewReader(r)
	case "zstd":
		d, err := zstd.NewReader(r, zstd.WithDecoderConcurrency(1))
		if err != nil {
			return nil, err
		}
		return zstdReader{d}, nil
	}
	return distro.StdDecompress(format, r)
}

// zstdReader gives a *zstd.Decoder the Close that returns nothing a caller
// must check.
type zstdReader struct{ d *zstd.Decoder }

func (z zstdReader) Read(p []byte) (int, error) { return z.d.Read(p) }

func (z zstdReader) Close() error {
	z.d.Close()
	return nil
}
