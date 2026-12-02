package main

import (
	"context"
	"fmt"
	"os"
	"os/signal"
	"syscall"

	"github.com/kubenetworks/kubecap/internal/cli"
	_ "k8s.io/client-go/plugin/pkg/client/auth"
)

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if err := cli.NewRootCommand("kubecap").ExecuteContext(ctx); err != nil {
		fmt.Fprintf(os.Stderr, "kubecap: %v\n", err)
		os.Exit(1)
	}
}
