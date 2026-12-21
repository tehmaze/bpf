package ciliumdiff

import (
	"fmt"
	"strconv"
	"strings"

	"github.com/tehmaze/bpf/ebpf/object"
)

// Tail is one program that a loader puts in a program array: the BTF decl tag
// "tail:<map>/<index>" on the function says where.
type Tail struct {
	Program string
	Map     string
	Index   uint32
}

const tailPrefix = "tail:"

// Tails returns the tail call targets that the object's functions declare, in
// program order. A tag that does not parse is an error; a function without
// one is not a tail.
func Tails(c *object.Collection) ([]Tail, error) {
	var out []Tail
	if c.BTF == nil {
		return nil, nil
	}
	for _, p := range c.Programs {
		fn := c.BTF.Func(p.Name)
		if fn == nil {
			continue
		}
		for _, tag := range c.BTF.DeclTags(fn.ID) {
			spec, ok := strings.CutPrefix(tag, tailPrefix)
			if !ok {
				continue
			}
			mapName, idx, ok := strings.Cut(spec, "/")
			n, err := strconv.ParseUint(idx, 10, 32)
			if !ok || err != nil || mapName == "" {
				return nil, fmt.Errorf("ciliumdiff: program %s: malformed tag %q", p.Name, tag)
			}
			if c.Map(mapName) == nil {
				return nil, fmt.Errorf("ciliumdiff: program %s: tag %q names no map", p.Name, tag)
			}
			out = append(out, Tail{Program: p.Name, Map: mapName, Index: uint32(n)})
		}
	}
	return out, nil
}
