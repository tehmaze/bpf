#!/bin/sh
# The script of the ssh-shell-production, -staging and -development workloads.
# The test starts the distro's sshd under the compiled baseline and runs this
# on the host with:
#
#   WORKLOAD_MODE      docker or systemd
#   WORKLOAD_BUILTIN   the baseline: ssh-shell-production, -staging or -development
#   WORKLOAD_FILTERED  0 in the control run, 1 in the filtered run
#   WORKLOAD_SSH       host:port of the container's sshd
#   WORKLOAD_EXEC      prefix that runs a program as root in the container
#
# It logs in as an unprivileged user with a key generated for the run and
# works as an administrator does on an interactive host. Exit status 0 means
# that every scenario worked, and that the baseline stopped what it should.
set -eu

fail() { echo "workload: $*" >&2; exit 1; }
note() { echo "workload: $*"; }

here=$(cd "$(dirname "$0")" && pwd)
tier=${WORKLOAD_BUILTIN#ssh-shell-}
filtered=${WORKLOAD_FILTERED:-0}
host=${WORKLOAD_SSH%:*}
port=${WORKLOAD_SSH##*:}

# Test-only users and passwords of the container. They exist only in it.
user=wluser
other=wlother
pw_user='Zr4-quill-9xTmv-old'
pw_other='Hb7-lantern-3kRwe-oth'
pw_new='Gq8-rowan-Ft9mz-new'

tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT

ssh-keygen -q -t ed25519 -N '' -C workload-test-only -f "$tmp/key"

# In the container, as root.
exec_() { $WORKLOAD_EXEC "$@"; }

# One command as the user over ssh. The command is one string, run by the
# user's login shell. SSH_TTY=-tt forces a pty.
ssh_() {
	# shellcheck disable=SC2086
	TERM=xterm ssh ${SSH_TTY:-} -i "$tmp/key" -p "$port" -o BatchMode=yes -o IdentitiesOnly=yes \
		-o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o LogLevel=ERROR \
		-o ConnectTimeout=10 "$user@$host" "$@"
}

want=0
[ "$filtered" = 1 ] && want=2

# 0. The container: two users, passwordless sudo for the first, its key.
# pam_loginuid fails in a container without CAP_AUDIT_CONTROL and would stop
# every login, so it is made optional.
# shellcheck disable=SC2016
exec_ sh -c '
set -e
id "$1" >/dev/null 2>&1 || useradd -m -s /bin/bash "$1"
id "$2" >/dev/null 2>&1 || useradd -m -s /bin/bash "$2"
echo "$1:$3" | chpasswd
echo "$2:$4" | chpasswd
printf "%s ALL=(ALL) NOPASSWD:ALL\n" "$1" > /etc/sudoers.d/workload
chmod 440 /etc/sudoers.d/workload
install -d -m 700 -o "$1" -g "$1" "/home/$1/.ssh"
printf "%s\n" "$5" > "/home/$1/.ssh/authorized_keys"
chown "$1:$1" "/home/$1/.ssh/authorized_keys"
chmod 600 "/home/$1/.ssh/authorized_keys"
if [ -f /etc/pam.d/sshd ]; then
	sed -i -E "s/^session[[:space:]]+required[[:space:]]+pam_loginuid\.so/session optional pam_loginuid.so/" /etc/pam.d/sshd
fi
' sh "$user" "$other" "$pw_user" "$pw_other" "$(cat "$tmp/key.pub")" || fail "preparing the container failed"

# 1. A login with the key runs a command.
i=0
while :; do
	out=$(ssh_ 'id -un' 2>&1) && break
	i=$((i + 1))
	[ "$i" -ge 40 ] && fail "no login with the key: $out"
	sleep 0.5
done
[ "$out" = "$user" ] || fail "id -un: $out"
note "key login works"

# 2. An interactive shell on a pty, fed one line at a time like a person types.
# vi runs non-interactively (-es), because it would read the script's next
# lines from the terminal otherwise. The http server runs in the background and
# is stopped at the end.
cat > "$tmp/session" <<'SESSION'
cd "$HOME"
ls /etc > /dev/null; echo "STEP ls=$?"
ps -e > /dev/null; echo "STEP ps=$?"
top -bn1 > /dev/null; echo "STEP top=$?"
printf 'hello\n' > edit.txt
vi -es -c '%s/hello/world/' -c wq edit.txt < /dev/null; echo "STEP vi=$?"
r=$(cat edit.txt); echo "STEP edit=$r"
tar czf t.tgz edit.txt; mkdir -p x; tar xzf t.tgz -C x; r=$(cat x/edit.txt); echo "STEP tar=$r"
mkdir -p www; echo curl-ok > www/index.html
(cd www && python3 -m http.server 8099 --bind 127.0.0.1 > /dev/null 2>&1 &)
sleep 2
r=$(curl -fsS http://127.0.0.1:8099/); echo "STEP curl=$r"
pkill -u "$(id -u)" -f 'http.server 8099'
exit
SESSION

(
	while IFS= read -r line; do
		printf '%s\n' "$line"
		sleep 0.3
	done < "$tmp/session"
) | SSH_TTY=-tt ssh_ > "$tmp/pty.out" 2>&1 || { cat "$tmp/pty.out"; fail "the interactive session failed"; }

for step in "ls=0" "ps=0" "top=0" "vi=0" "edit=world" "tar=world" "curl=curl-ok"; do
	grep -q "STEP $step" "$tmp/pty.out" || { cat "$tmp/pty.out"; fail "interactive session: no STEP $step"; }
done
note "interactive shell: ls, ps, top, vi, tar and curl to a local server work"

# 3. sudo -i, a file edited as root, su with a password and passwd.
out=$(ssh_ 'sudo -n -i id -u' 2>&1) || fail "sudo -i: $out"
[ "$out" = 0 ] || fail "sudo -i id -u: $out"

# The filter is inherited across the privilege switch.
out=$(ssh_ "sudo -n -i grep '^Seccomp:' /proc/self/status" 2>&1) || fail "sudo -i status: $out"
echo "$out" | grep -Eq "^Seccomp:[[:space:]]+$want\$" || fail "inside sudo -i: $out (want Seccomp: $want)"

out=$(ssh_ sh 2>&1 <<'EDIT'
set -e
printf 'alpha\n' | sudo -n tee /etc/workload-edit.txt > /dev/null
sudo -n vi -es -c '%s/alpha/beta/' -c wq /etc/workload-edit.txt < /dev/null
sudo -n cat /etc/workload-edit.txt
EDIT
) || fail "edit under sudo: $out"
[ "$out" = beta ] || fail "edit under sudo: $out"
note "sudo -i and an edit as root work"

# su and passwd read their passwords from the terminal: a small python helper
# gives them a pty.
out=$(ssh_ "python3 - '$pw_other' -- su $other -c 'id; grep ^Seccomp: /proc/self/status'" < "$here/ptyrun.py" 2>&1) || fail "su: $out"
echo "$out" | grep -q "($other)" || fail "su: $out"
echo "$out" | grep -Eq "Seccomp:[[:space:]]+$want" || fail "inside su: $out (want Seccomp: $want)"
note "su with a password runs the setuid binary"

before=$(exec_ getent shadow "$user")
out=$(ssh_ "python3 - '$pw_user' '$pw_new' '$pw_new' -- passwd" < "$here/ptyrun.py" 2>&1) || fail "passwd: $out"
after=$(exec_ getent shadow "$user")
[ "$before" != "$after" ] || fail "passwd said ok but /etc/shadow is the same: $out"
note "passwd changed the user's own password in /etc/shadow"

# 4. The kernel says whether the baseline is in force in the login shell. sudo
# needs no_new_privs off.
st=$(ssh_ "grep -E '^(Seccomp|NoNewPrivs):' /proc/self/status" 2>&1) || fail "status: $st"
echo "$st" | grep -Eq "^Seccomp:[[:space:]]+$want\$" || fail "login shell: $st (want Seccomp: $want)"
echo "$st" | grep -Eq '^NoNewPrivs:[[:space:]]+0$' || fail "login shell: $st (want NoNewPrivs: 0)"
note "login shell: Seccomp $want, NoNewPrivs 0"

# 5. Debuggers: denied in production, allowed in staging and development.
case $tier in
production)
	if [ "$filtered" = 1 ]; then
		if out=$(ssh_ 'strace true 2>&1'); then
			fail "strace ran under the production baseline: $out"
		fi
		echo "$out" | grep -qi 'not permitted' || fail "strace failed, but not with a permission error: $out"
		note "strace is refused with a permission error"
	else
		out=$(ssh_ 'strace true 2>&1') || fail "strace true in the control: $out"
		note "strace works without the filter"
	fi
	;;
staging | development)
	out=$(ssh_ 'strace -f true 2>&1') || fail "strace -f true: $out"
	note "strace -f true works"

	# gdb cannot turn ASLR off under the personality lock and says so.
	out=$(ssh_ 'gdb -batch -ex run --args true 2>&1') || fail "gdb: $out"
	echo "$out" | grep -q 'exited normally' || fail "gdb did not run the program: $out"
	if [ "$filtered" = 1 ]; then
		echo "$out" | grep -qi 'disabling address space randomization' || note "gdb gave no ASLR warning"
	fi
	note "gdb -batch ran a program"

	# A software event needs no hardware counters, but a kernel with
	# perf_event_paranoid above 2 refuses it to everyone.
	paranoid=$(ssh_ 'cat /proc/sys/kernel/perf_event_paranoid')
	if [ "$paranoid" -gt 2 ]; then
		note "SKIP perf: the kernel has perf_event_paranoid $paranoid"
	else
		out=$(ssh_ 'perf stat -e task-clock true 2>&1') || fail "perf stat: $out"
		echo "$out" | grep -q 'task-clock' || fail "perf stat: $out"
		note "perf stat -e task-clock works"
	fi
	;;
esac

# 6. eBPF: one trivial socket filter program in the development baseline, a
# refusal in the others. The helper loads nothing when the call is refused, and
# the others never run it without the filter.
case $tier in
development)
	if out=$(ssh_ 'sudo -n /usr/local/bin/bpfload 2>&1'); then
		note "bpf: $out"
	else
		fail "bpfload under the development baseline: $out"
	fi
	;;
*)
	if [ "$filtered" = 1 ]; then
		if out=$(ssh_ 'sudo -n /usr/local/bin/bpfload 2>&1'); then
			fail "the bpf call worked under the $tier baseline: $out"
		fi
		echo "$out" | grep -qi 'operation not permitted' || fail "bpf failed, but not with EPERM: $out"
		note "bpf is refused with EPERM"
	fi
	;;
esac

echo "workload ok: $tier ssh host, filtered=$filtered"
