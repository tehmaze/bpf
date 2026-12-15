/* Minimal helper macros for the testelf fixtures. MIT licensed, written for
 * this repository; it only uses the libbpf headers (LGPL-2.1 OR BSD-2-Clause)
 * that gen.sh installs at build time. */
#ifndef TESTELF_H
#define TESTELF_H

#include <linux/bpf.h>
#include <bpf/bpf_helpers.h>

#define __naked __attribute__((naked))
#define __noinline __attribute__((noinline))
#define __used __attribute__((used))

/* Test expectations, as BTF decl tags on the function. The tag strings follow
 * the convention of the kernel's verifier selftests, which a later phase
 * reads. */
#define __failure __attribute__((btf_decl_tag("comment:test_expect_failure")))
#define __success __attribute__((btf_decl_tag("comment:test_expect_success")))
#define __msg(m) __attribute__((btf_decl_tag("comment:test_expect_msg=" m)))
#define __retval(v) __attribute__((btf_decl_tag("comment:test_retval=" #v)))
#define __description(d) __attribute__((btf_decl_tag("comment:test_description=" d)))

/* Inline assembler operands. */
#define __imm(name) [name] "i"(name)
#define __imm_addr(name) [name] "i"(&name)

#endif
