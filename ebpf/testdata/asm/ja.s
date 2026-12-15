	.text
	r0 = 0
	goto b
a:
	r0 += 1
	goto c
b:
	r0 += 10
	goto a
c:
	r0 += 100
	if r0 < 111 goto a
	goto d
d:
	exit
