// Command bpf-loadcheck-init is the guest init of bpf-loadcheck's VMs.
//
// It runs as PID 1 inside the guest. It mounts proc, sysfs, devtmpfs, tmpfs,
// bpf, securityfs, debugfs, tracefs and cgroup2, and sets RLIMIT_MEMLOCK to
// unlimited, because kernels before 5.11 charge BPF memory to it. It then runs the test
// binary named in /vmrun.json, sends the requested files back over the second
// serial port (ttyS1), or over the serial console if the guest has no second
// port, and restarts the machine, which qemu's -no-reboot turns into an
// exit.
//
// The program is built static for linux and is not meant to be run by hand.
// On other operating systems it prints a message and exits with status 2.
package main
