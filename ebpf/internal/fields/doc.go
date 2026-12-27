// Package fields knows which fields of an eBPF instruction its opcode leaves
// unused.
//
// The kernel reserves such a field and refuses a program that puts a value in
// it. The offset of an exit is the exception: no release looks at it.
package fields
