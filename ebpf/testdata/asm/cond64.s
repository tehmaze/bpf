	.text
	r1 = 5
	r2 = 7
	if r1 == 5 goto end
	if r1 == r2 goto end
	if r1 != 5 goto end
	if r1 != r2 goto end
	if r1 > 5 goto end
	if r1 > r2 goto end
	if r1 >= 5 goto end
	if r1 >= r2 goto end
	if r1 < 5 goto end
	if r1 < r2 goto end
	if r1 <= 5 goto end
	if r1 <= r2 goto end
	if r1 s> 5 goto end
	if r1 s> r2 goto end
	if r1 s>= 5 goto end
	if r1 s>= r2 goto end
	if r1 s< 5 goto end
	if r1 s< r2 goto end
	if r1 s<= 5 goto end
	if r1 s<= r2 goto end
	if r1 & 5 goto end
	if r1 & r2 goto end
end:
	exit
