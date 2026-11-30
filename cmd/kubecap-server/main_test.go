package main

import (
	"strings"
	"sync"
	"testing"
	"time"
)

type blockingStoreCloser struct {
	started chan struct{}
	release chan struct{}
}

func (c *blockingStoreCloser) Close() error {
	close(c.started)
	<-c.release
	return nil
}

func TestShutdownServerIncludesClickHouseCloseInOverallDeadline(t *testing.T) {
	closer := &blockingStoreCloser{started: make(chan struct{}), release: make(chan struct{})}
	defer close(closer.release)
	var workers sync.WaitGroup
	started := time.Now()
	err := shutdownServer(nil, nil, &workers, closer, 25*time.Millisecond)
	if err == nil || !strings.Contains(err.Error(), "cleanup") {
		t.Fatalf("blocking Store.Close error = %v, want overall cleanup timeout", err)
	}
	if elapsed := time.Since(started); elapsed > time.Second {
		t.Fatalf("blocking Store.Close escaped cleanup deadline: %s", elapsed)
	}
	<-closer.started
}
