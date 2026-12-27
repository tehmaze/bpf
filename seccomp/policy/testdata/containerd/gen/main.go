// Command gen prints the seccomp profile that containerd's CRI plugin gives a
// Kubernetes pod with the seccomp profile RuntimeDefault and the default
// capabilities, for the architecture it is built for.
package main

import (
	"context"
	"encoding/json"
	"fmt"
	"log"
	"os"
	"runtime"
	"strings"

	"github.com/containerd/containerd/v2/contrib/seccomp"
	"github.com/containerd/containerd/v2/core/containers"
	"github.com/containerd/containerd/v2/pkg/namespaces"
	"github.com/containerd/containerd/v2/pkg/oci"
)

func main() {
	ctx := namespaces.WithNamespace(context.Background(), "k8s.io")

	// The default spec holds containerd's default capabilities, which the
	// CRI plugin grants a container that adds and drops none.
	spec, err := oci.GenerateSpecWithPlatform(ctx, nil, "linux/"+runtime.GOARCH, &containers.Container{ID: "gen"})
	if err != nil {
		log.Fatal(err)
	}

	// The capabilities go to standard error, the profile to standard output.
	fmt.Fprintf(os.Stderr, "capabilities: %s\n", strings.Join(spec.Process.Capabilities.Bounding, " "))

	enc := json.NewEncoder(os.Stdout)
	enc.SetIndent("", "  ")

	if err := enc.Encode(seccomp.DefaultProfile(spec)); err != nil {
		log.Fatal(err)
	}
}
