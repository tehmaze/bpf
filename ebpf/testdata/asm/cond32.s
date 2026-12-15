	.text
	w1 = 5
	w2 = 7
	if w1 == 5 goto end
	if w1 == w2 goto end
	if w1 != 5 goto end
	if w1 != w2 goto end
	if w1 > 5 goto end
	if w1 > w2 goto end
	if w1 >= 5 goto end
	if w1 >= w2 goto end
	if w1 < 5 goto end
	if w1 < w2 goto end
	if w1 <= 5 goto end
	if w1 <= w2 goto end
	if w1 s> 5 goto end
	if w1 s> w2 goto end
	if w1 s>= 5 goto end
	if w1 s>= w2 goto end
	if w1 s< 5 goto end
	if w1 s< w2 goto end
	if w1 s<= 5 goto end
	if w1 s<= w2 goto end
	if w1 & 5 goto end
	if w1 & w2 goto end
end:
	exit
