package docexamples_test

import (
	"fmt"
	"log"
	"slices"

	"github.com/tehmaze/bpf/seccomp"
)

// Example_systemdGroups compares what @system-service means in two pinned
// releases of systemd. A policy that uses @systemd:system-service without
// pinning spec.groupVersions.systemd gets the newest release (262).
func Example_systemdGroups() {
	fmt.Println("pinned releases:", seccomp.SystemdReleases())

	old, err := seccomp.SystemdGroup(252, "@system-service")
	if err != nil {
		log.Fatal(err)
	}

	cur, err := seccomp.SystemdGroup(259, "@system-service")
	if err != nil {
		log.Fatal(err)
	}

	fmt.Printf("@system-service: %d calls in 252, %d in 259\n", len(old), len(cur))

	for _, name := range cur {
		if !slices.Contains(old, name) {
			fmt.Println("added in a release after 252:", name)
		}
	}

	for _, name := range old {
		if !slices.Contains(cur, name) {
			fmt.Println("removed in a release after 252:", name)
		}
	}

	// Output:
	// pinned releases: [245 246 247 248 249 250 251 252 253 254 255 256 257 258 259 260 261 262]
	// @system-service: 376 calls in 252, 395 in 259
	// added in a release after 252: file_getattr
	// added in a release after 252: file_setattr
	// added in a release after 252: fstatat
	// added in a release after 252: getxattrat
	// added in a release after 252: landlock_add_rule
	// added in a release after 252: landlock_create_ruleset
	// added in a release after 252: landlock_restrict_self
	// added in a release after 252: listmount
	// added in a release after 252: listxattrat
	// added in a release after 252: llseek
	// added in a release after 252: lsm_get_self_attr
	// added in a release after 252: lsm_list_modules
	// added in a release after 252: mseal
	// added in a release after 252: newfstat
	// added in a release after 252: open_tree
	// added in a release after 252: removexattrat
	// added in a release after 252: seccomp
	// added in a release after 252: setxattrat
	// added in a release after 252: statmount
}
