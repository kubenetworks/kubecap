//go:build !linux

package main

import (
	"fmt"
	"os"
)

func main() {
	fmt.Fprintln(os.Stderr, "kubecap-agent is supported only on Linux nodes")
	os.Exit(1)
}
