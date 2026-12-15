	.text
	r0 = 0
	r6 = 0
outer:
	if r6 s>= 4 goto done
	r7 = 0
inner:
	if w7 >= 3 goto next
	r8 = 0x0000000100000001 ll
	r0 += r8
	r7 += 1
	if r7 != 100 goto inner
next:
	r6 += 1
	goto outer
done:
	exit
