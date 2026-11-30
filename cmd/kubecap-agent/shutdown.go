package main

import (
	"errors"
	"fmt"
	"io"
	"time"

	"google.golang.org/grpc"
)

// stopAgent gives graceful gRPC and the shared eBPF engine one overall budget.
func stopAgent(server *grpc.Server, engine io.Closer, timeout time.Duration) error {
	started := time.Now()
	deadline := time.NewTimer(timeout)
	defer deadline.Stop()
	var cleanupErr error
	gracefulDone := make(chan struct{})
	go func() { server.GracefulStop(); close(gracefulDone) }()
	select {
	case <-gracefulDone:
	case <-deadline.C:
		server.Stop()
		<-gracefulDone
		cleanupErr = fmt.Errorf("Agent cleanup exceeded %s during graceful gRPC shutdown", timeout)
	}
	if engine == nil {
		return cleanupErr
	}
	closeDone := make(chan error, 1)
	go func() { closeDone <- engine.Close() }()
	remaining := time.Until(started.Add(timeout))
	if remaining <= 0 {
		return errors.Join(cleanupErr, fmt.Errorf("Agent cleanup exceeded %s during eBPF Engine.Close", timeout))
	}
	timer := time.NewTimer(remaining)
	defer timer.Stop()
	select {
	case err := <-closeDone:
		return errors.Join(cleanupErr, err)
	case <-timer.C:
		return errors.Join(cleanupErr, fmt.Errorf("Agent cleanup exceeded %s during eBPF Engine.Close", timeout))
	}
}
