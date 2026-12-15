	.text
	r0 = 0
	r3 = r1
	r3 += r2
loop:
	if r1 >= r3 goto done
	r4 = *(u8 *)(r1 + 0)
	r0 += r4
	r1 += 1
	goto loop
done:
	exit
