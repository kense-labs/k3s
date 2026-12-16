// Diagnostic only. Build from the pinned upstream Go module to use its real client.
package main

import (
	"fmt"
	"os"

	"github.com/k3s-io/k3s/tests"
)

func main() {
	if len(os.Args) != 2 {
		fmt.Fprintln(os.Stderr, "usage: probe_go_deployments KUBECONFIG")
		os.Exit(2)
	}
	path := os.Args[1]
	nodes, err := tests.ParseNodes(path)
	if err != nil || len(nodes) == 0 {
		fmt.Fprintln(os.Stderr, "cannot list a nonempty cluster:", err)
		os.Exit(2)
	}
	fmt.Println("nodes:", len(nodes))
	if err := tests.CheckDefaultDeployments(path); err != nil {
		fmt.Fprintln(os.Stderr, "CheckDefaultDeployments:", err)
		for _, name := range []string{"coredns", "local-path-provisioner", "metrics-server", "traefik"} {
			if reason := tests.CheckDeployments(path, "kube-system", name); reason != nil {
				fmt.Fprintln(os.Stderr, reason)
			}
		}
		os.Exit(1)
	}
	fmt.Println("CheckDefaultDeployments passed")
}
