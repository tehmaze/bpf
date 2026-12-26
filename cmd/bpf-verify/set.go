package main

import (
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"strconv"
	"strings"

	"github.com/tehmaze/bpf/ebpf/object"
)

// setVariables stores the values of -set, each NAME=VALUE, in the global
// variables of c.
func setVariables(c *object.Collection, values []string) error {
	for _, s := range values {
		name, value, ok := strings.Cut(s, "=")
		if !ok || name == "" {
			return fmt.Errorf("%q: want NAME=VALUE", s)
		}

		v, err := c.Variable(name)
		if err != nil {
			return err
		}

		data, err := encode(value, v.Size, c.ByteOrder)
		if err != nil {
			return fmt.Errorf("%s: %w", name, err)
		}

		if err := v.Set(data); err != nil {
			return fmt.Errorf("%s: %w", name, err)
		}
	}

	return nil
}

// encode returns the bytes of a variable of size bytes that holds value: an
// integer, true, false, or "hex:" and the bytes themselves.
func encode(value string, size uint32, order binary.ByteOrder) ([]byte, error) {
	if digits, ok := strings.CutPrefix(value, "hex:"); ok {
		data, err := hex.DecodeString(digits)
		if err != nil {
			return nil, fmt.Errorf("%q: %w", value, err)
		}

		if len(data) != int(size) {
			return nil, fmt.Errorf("%q has %d bytes, the variable %d", value, len(data), size)
		}

		return data, nil
	}

	switch size {
	case 1, 2, 4, 8:
	default:
		return nil, fmt.Errorf("the variable has %d bytes: give them as hex:BYTES", size)
	}

	n, err := integer(value, int(size)*8)
	if err != nil {
		return nil, err
	}

	data := make([]byte, 8)
	if order == binary.BigEndian {
		order.PutUint64(data, n)

		return data[8-size:], nil
	}

	order.PutUint64(data, n)

	return data[:size], nil
}

// integer parses value as an unsigned or a negative number of bits bits.
func integer(value string, bits int) (uint64, error) {
	switch value {
	case "true":
		return 1, nil
	case "false":
		return 0, nil
	}

	var (
		n   uint64
		err error
	)

	if strings.HasPrefix(value, "-") {
		var i int64

		i, err = strconv.ParseInt(value, 0, bits)
		n = uint64(i)
	} else {
		n, err = strconv.ParseUint(value, 0, bits)
	}

	switch {
	case errors.Is(err, strconv.ErrRange):
		return 0, fmt.Errorf("%s does not fit in %d bits", value, bits)
	case err != nil:
		return 0, fmt.Errorf("%q is not a number, true, false or hex:BYTES", value)
	}

	return n, nil
}
