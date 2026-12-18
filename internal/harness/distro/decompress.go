package distro

import (
	"compress/bzip2"
	"compress/gzip"
	"fmt"
	"io"
)

func stdDecompress(format string, r io.Reader) (io.Reader, error) {
	switch format {
	case "", "none":
		return r, nil
	case "gzip":
		return gzip.NewReader(r)
	case "bzip2":
		return bzip2.NewReader(r), nil
	}
	return nil, fmt.Errorf("distro: no decompressor for %q in the standard library (xz and zstd come from the command)", format)
}
