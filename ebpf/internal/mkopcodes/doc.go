// Command mkopcodes generates the named opcode constants of package ebpf.
//
// One table, built in main.go, defines every constant. The command writes:
//
//   - zopcodes.go, the constants themselves;
//   - zbuilders.go, one Instruction builder function per opcode form;
//   - zopcodes_test.go, tables of the same constants and builders for the
//     tests;
//   - testdata/opcodes/mnemonics.txt and builders.txt, the LLVM assembler
//     lines that testdata/opcodes/gen.sh feeds to llvm-mc to build the
//     llvm.golden and builders.golden files.
//
// Run it through go generate in package ebpf.
package main
