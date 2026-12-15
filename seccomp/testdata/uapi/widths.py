#!/usr/bin/env python3
"""Reads the prototypes of include/linux/syscalls.h and prints, for every
system call, the width in bits that the kernel gives each argument: 32 for the
types the SYSCALL_DEFINE wrappers cut to 32 bits or less (int, unsigned int,
u32, pid_t, ...), 64 for the types that are as wide as a register (pointers,
long, size_t, ...) on the 64-bit ABIs. On 32-bit ABIs every argument is 32
bits; the table says nothing about them.

Output is facts only: "name<TAB>w0 w1 ...". Run by extract.sh inside the
container of gen.sh.
"""
import re
import sys

# Typedefs of the kernel's syscall prototypes, by width on 64-bit ABIs. A name
# missing here stops the run: add it after looking at its definition.
POINTER = """cap_user_header_t cap_user_data_t __sighandler_t""".split()
WIDE = """uint64_t int64_t size_t ssize_t off_t loff_t time_t clock_t aio_context_t u64 __u64 s64 __s64
uintptr_t intptr_t kernel_ulong_t kernel_long_t __kernel_long_t __kernel_ulong_t
__kernel_old_time_t __kernel_off_t __kernel_loff_t __kernel_ssize_t __kernel_size_t
old_sigset_t time64_t __kernel_time_t __kernel_time64_t __kernel_clock_t ptrdiff_t""".split()
NARROW = """uint32_t int32_t uint16_t int16_t uint8_t int8_t pid_t uid_t gid_t mode_t umode_t key_t key_serial_t timer_t clockid_t mqd_t
u32 __u32 s32 __s32 u16 __u16 s16 __s16 u8 __u8 s8 __s8 qid_t id_t rwf_t __kernel_rwf_t
old_uid_t old_gid_t uid16_t gid16_t __kernel_pid_t __kernel_uid_t __kernel_gid_t
__kernel_mode_t __kernel_key_t __kernel_timer_t __kernel_clockid_t __kernel_mqd_t
__kernel_old_uid_t __kernel_old_gid_t __kernel_uid32_t __kernel_gid32_t __kernel_daddr_t
__kernel_mqd_t old_dev_t __kernel_old_dev_t __kernel_dev_t dev_t __kernel_ipc_pid_t
__kernel_uid16_t __kernel_gid16_t __kernel_old_pid_t __kernel_old_gid_t""".split()
UNKNOWN = set()
BUILTIN = {"unsigned", "signed", "long", "int", "short", "char", "const", "volatile", "_Bool"}

# Arch-specific prototypes that syscalls.h does not have, and names whose
# prototype goes by another name. Facts of the ABI (arch/x86/kernel/sys_x86_64.c,
# arch/x86/include/asm/syscalls.h, arch/x86/kernel/ldt.c, ...), written as the
# widths only.
SUPPLEMENT = {
    # mmap(addr, len, prot, flags, fd, off): all unsigned long.
    "mmap": [64, 64, 64, 64, 64, 64],
    "mmap2": [64, 64, 64, 64, 64, 64],
    # ipc(call, first, second, third, ptr, fifth).
    "ipc": [32, 32, 64, 64, 64, 64],
    "arch_prctl": [32, 64],
    "modify_ldt": [32, 64, 64],
    "set_thread_area": [64],
    "get_thread_area": [64],
    "iopl": [32],
    "ioperm": [64, 64, 32],
    "sigreturn": [],
    "rt_sigreturn": [],
    "fork": [],
    "vfork": [],
    "pipe": [64],
    "uretprobe": [],
    # 32-bit ABIs only (arm and riscv private calls, the 32-bit ABIs' uid calls
    # have the prototype of the call without the suffix, see ALIASES).
    "riscv_flush_icache": [64, 64, 64],
    "riscv_hwprobe": [64, 64, 64, 64, 32],
    "cacheflush": [64, 64, 64],
    "_sysctl": [64],
}

# Names of the system call tables whose prototype is the one of another name:
# the entry points of the tables (the fourth column) are the same.
ALIASES = {
    "umount2": "umount",
    "_llseek": "llseek",
    "_newselect": "select",
    "ugetrlimit": "getrlimit",
}


def strip(text):
    text = re.sub(r"/\*.*?\*/", " ", text, flags=re.S)
    text = re.sub(r"//[^\n]*", " ", text)
    text = re.sub(r"^\s*#[^\n]*(\\\n[^\n]*)*", " ", text, flags=re.M)
    return text


def width(param):
    p = re.sub(r"__[a-z_]+\b", lambda m: "" if m.group(0) in ("__user", "__percpu", "__rcu", "__force") else m.group(0), param)
    if "*" in p or "[" in p:
        return 64
    toks = [t for t in re.findall(r"[A-Za-z_][A-Za-z0-9_]*", p)]
    if not toks:
        raise SystemExit("empty parameter %r" % param)
    if toks[0] in ("struct", "union"):
        raise SystemExit("struct by value: %r" % param)
    if toks[0] == "enum":
        return 32
    # Leading builtin words, then maybe a typedef, then the name.
    i = 0
    run = []
    while i < len(toks) and toks[i] in BUILTIN:
        run.append(toks[i])
        i += 1
    if run and (run != ["const"]):
        return 64 if "long" in run else 32
    # const typedef name
    rest = [t for t in toks if t not in BUILTIN]
    typ = rest[0]
    if typ in WIDE or typ in POINTER:
        return 64
    if typ in NARROW:
        return 32
    UNKNOWN.add(typ)
    return 64


def split_params(s):
    out, depth, cur = [], 0, ""
    for ch in s:
        if ch in "([":
            depth += 1
        elif ch in ")]":
            depth -= 1
        if ch == "," and depth == 0:
            out.append(cur.strip())
            cur = ""
        else:
            cur += ch
    if cur.strip():
        out.append(cur.strip())
    return out


def main():
    src = strip(open(sys.argv[1]).read())
    protos = {}
    for m in re.finditer(r"asmlinkage\s+long\s+sys_([A-Za-z0-9_]+)\s*\(([^;{]*)\)\s*;", src):
        name, params = m.group(1), m.group(2).strip()
        if name in protos:
            continue  # the first of the #if variants
        plist = [] if params in ("", "void") else split_params(params)
        protos[name] = [width(p) for p in plist]
    if UNKNOWN:
        raise SystemExit("unknown types: %s" % " ".join(sorted(UNKNOWN)))
    for k, v in SUPPLEMENT.items():
        protos.setdefault(k, v)
    # Names the tables use that differ from the prototype's.
    aliases = dict(ALIASES, mmap="mmap_pgoff")
    # The 32-bit ABIs have time64 variants and uid and gid calls with 32 in
    # their names: the prototypes of the calls without the suffix.
    for name in ("clock_gettime", "clock_settime", "clock_adjtime", "timer_gettime", "timer_settime",
                 "timerfd_gettime", "timerfd_settime"):
        aliases[name + "64"] = name
    for name in ("clock_getres", "clock_nanosleep", "utimensat", "pselect6", "ppoll", "io_pgetevents", "recvmmsg",
                 "mq_timedsend", "mq_timedreceive", "semtimedop", "rt_sigtimedwait", "futex", "sched_rr_get_interval"):
        aliases[name + "_time64"] = name
    for name in ("chown", "lchown", "fchown", "getuid", "getgid", "geteuid", "getegid", "setreuid", "setregid",
                 "getgroups", "setgroups", "setresuid", "getresuid", "setresgid", "getresgid", "setuid", "setgid",
                 "setfsuid", "setfsgid"):
        aliases[name + "32"] = name
    for alias, real in aliases.items():
        if alias not in protos and real in protos:
            protos[alias] = protos[real]
    for name in sorted(protos):
        print("%s\t%s" % (name, " ".join(str(w) for w in protos[name])))


main()
