	.text
# llvm-mc does not relax out-of-range branches (it aborts with "Branch target
# out of insn range"), so this is the long form written out by hand, the way
# ebpf.Assembler promotes it with WithLongJumps.
	r1 = 5
	if r1 != 5 goto +1
	gotol far
	if r1 & 2 goto +1
	goto +1
	gotol far
	if w1 s>= 3 goto +1
	gotol far
	gotol far
	.rept 32768
	r0 += 1
	.endr
far:
	exit
