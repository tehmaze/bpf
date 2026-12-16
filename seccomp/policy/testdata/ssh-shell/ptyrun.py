# Runs a command on a pty and answers its password prompts, for su and passwd,
# which read from the terminal. Usage:
#
#   python3 - ANSWER... -- COMMAND [ARG ...] < ptyrun.py
#
# The n-th prompt that ends in "password:" gets the n-th ANSWER. The output of
# the command is printed and its exit status is returned. The answers are
# test-only values of the workload.
import os
import pty
import re
import select
import sys
import time

sep = sys.argv.index("--")
answers = sys.argv[1:sep]
argv = sys.argv[sep + 1:]

pid, fd = pty.fork()
if pid == 0:
    os.execvp(argv[0], argv)

out = b""
pending = b""
deadline = time.time() + 60

while True:
    ready, _, _ = select.select([fd], [], [], 1)
    if ready:
        try:
            data = os.read(fd, 4096)
        except OSError:
            break
        if not data:
            break
        out += data
        pending += data
        if answers and re.search(rb"[Pp]assword[^\n]*:\s*$", pending):
            os.write(fd, answers.pop(0).encode() + b"\n")
            pending = b""
    elif time.time() > deadline:
        os.kill(pid, 9)
        sys.stdout.write(out.decode(errors="replace"))
        sys.exit("ptyrun: timeout")

_, status = os.waitpid(pid, 0)
sys.stdout.write(out.decode(errors="replace"))
sys.exit(os.waitstatus_to_exitcode(status))
