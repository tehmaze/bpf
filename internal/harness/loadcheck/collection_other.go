//go:build !linux

package loadcheck

import "github.com/tehmaze/bpf/ebpf/object"

// LoadCollection always returns [ErrUnsupportedOS] on this operating system.
func LoadCollection(coll *object.Collection, names []string, opts ...Option) (*Collection, error) {
	return nil, ErrUnsupportedOS
}

// UpdateMap always returns [ErrUnsupportedOS] on this operating system.
func (c *Collection) UpdateMap(name string, key, value []byte) error { return ErrUnsupportedOS }

// ProgramFD always returns -1 on this operating system.
func (c *Collection) ProgramFD(name string) int { return -1 }

// Close forgets what c held; nothing is open on this operating system.
func (c *Collection) Close() error {
	if c != nil {
		c.mapFDs, c.btfFD = nil, -1
	}
	return nil
}
