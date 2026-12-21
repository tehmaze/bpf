/* funcs.c: calls to global functions that the object declares but does not
 * define. A loader supplies them at link time. They are not __ksym, so they
 * are not kfuncs. */
#include "bpf.h"

extern int ext_filter(void *ctx, int x);
extern int ext_other(int x);

SEC("xdp")
int calls_filter(void *ctx)
{
	return ext_filter(ctx, 21);
}

SEC("xdp")
int calls_both(void *ctx)
{
	return ext_filter(ctx, 1) + ext_other(2);
}

SEC("xdp")
int calls_filter_twice(void *ctx)
{
	return ext_filter(ctx, 3) + ext_filter(ctx, 4);
}
