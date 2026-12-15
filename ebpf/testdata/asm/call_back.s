	.text
	goto main
inc:
	r0 += 1
	exit
twice:
	call inc
	call inc
	exit
main:
	r0 = 40
	call twice
	exit
