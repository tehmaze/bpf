	.text
	r0 = 0
	gotol mid
back:
	r0 += 2
	gotol end
mid:
	r0 += 1
	r1 = 0x1122334455667788 ll
	gotol back
end:
	exit
