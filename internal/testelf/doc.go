// Package testelf is a minimal ELF loader for BPF test fixtures.
//
// It is meant for tests only. It understands legacy (non-BTF) map definitions
// in the "maps" section and a small set of relocations, and rejects the rest.
// The ebpf tests and benchmarks use it to load clang-compiled objects.
package testelf
