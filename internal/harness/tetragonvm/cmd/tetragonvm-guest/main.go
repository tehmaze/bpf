// Command tetragonvm-guest is the driver the Tetragon VM harness runs inside
// the qemu guest. See package guest.
package main

import (
	"context"
	"fmt"
	"os"

	"github.com/tehmaze/bpf/internal/harness/tetragonvm/guest"
	"github.com/tehmaze/bpf/internal/tetragon/scenario"
)

func main() { os.Exit(run()) }

func run() int {
	cfgRaw, err := os.ReadFile(guest.ConfigPath)
	if err != nil {
		return fail("read config: %v", err)
	}
	cfg, err := guest.ParseConfig(cfgRaw)
	if err != nil {
		return fail("%v", err)
	}
	scRaw, err := os.ReadFile(guest.ScenarioPath)
	if err != nil {
		return fail("read scenario: %v", err)
	}
	sc, err := scenario.ParseJSON(scRaw)
	if err != nil {
		return fail("%v", err)
	}
	if err := guest.Prepare(); err != nil {
		return fail("prepare: %v", err)
	}
	d := &guest.Driver{Config: cfg, Scenario: sc, Log: os.Stdout}
	if _, err := d.Run(context.Background()); err != nil {
		return fail("%v", err)
	}
	return 0
}

func fail(format string, a ...any) int {
	fmt.Printf("tvm-guest: "+format+"\n", a...)
	return 1
}
