	.text
	r0 = 0
	if r1 == 0 goto skip
	r2 = 0x1122334455667788 ll
	r3 = 0xffffffffffffffff ll
	if r2 > r3 goto skip
	r0 = 1
skip:
	r4 = 0x0102030405060708 ll
	if r4 != 0 goto out
	r0 = 2
out:
	exit
