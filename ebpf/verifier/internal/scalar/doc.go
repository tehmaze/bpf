// Package scalar is the abstract domain of the verifier's numbers.
//
// A [Scalar] describes the set of values a register may hold as a tristate
// number ([Tnum]) together with signed and unsigned bounds on its 64-bit
// value and on its low 32 bits, the same five views the kernel keeps. Every
// operation over-approximates: a concrete value that a register may hold
// before an instruction is contained in the abstract result after it.
package scalar
