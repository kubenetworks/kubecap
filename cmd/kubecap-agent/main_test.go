package main

import (
	"strings"
	"testing"
	"time"

	"google.golang.org/grpc"
)

type blockingEngineCloser struct {
	started chan struct{}
	release chan struct{}
}

func (c *blockingEngineCloser) Close() error {
	close(c.started)
	<-c.release
	return nil
}

func TestStopAgentIncludesEBPFCloseInOverallDeadline(t *testing.T) {
	closer := &blockingEngineCloser{started: make(chan struct{}), release: make(chan struct{})}
	defer close(closer.release)
	server := grpc.NewServer()
	started := time.Now()
	err := stopAgent(server, closer, 25*time.Millisecond)
	if err == nil || !strings.Contains(err.Error(), "cleanup") {
		t.Fatalf("blocking Engine.Close error = %v, want overall cleanup timeout", err)
	}
	if elapsed := time.Since(started); elapsed > time.Second {
		t.Fatalf("blocking Engine.Close escaped cleanup deadline: %s", elapsed)
	}
	<-closer.started
}
