//go:build !linux

package loadcheck

// InsertModule always returns [ErrUnsupportedOS] on this operating system.
func InsertModule(path string) error { return ErrUnsupportedOS }

// OpenModuleBTF always returns [ErrUnsupportedOS] on this operating system.
func OpenModuleBTF(name string) (*ModuleBTF, error) { return nil, ErrUnsupportedOS }

// Close does nothing on this operating system.
func (m *ModuleBTF) Close() error { return nil }
