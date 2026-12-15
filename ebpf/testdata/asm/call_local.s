	.text
	r6 = r2
	r1 = 20
	call double
	r7 = r0
	r1 = r6
	call double
	r0 += r7
	exit
double:
	r0 = r1
	r0 += r0
	exit
