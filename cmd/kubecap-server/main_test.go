package main

import (
	"context"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/kubenetworks/kubecap/internal/capture"
	"github.com/kubenetworks/kubecap/internal/ingest"
	"github.com/kubenetworks/kubecap/internal/traffic"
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

func TestExportSettingsFromEnvironmentValidateConsistentCapacity(t *testing.T) {
	t.Setenv("EXPORT_CONCURRENCY", "3")
	t.Setenv("EXPORT_SPOOL_LIMIT", "64Mi")
	t.Setenv("EXPORT_TOTAL_SPOOL_LIMIT", "128Mi")
	t.Setenv("EXPORT_TEMP_DIR", "/exports")
	settings, err := exportSettingsFromEnvironment()
	if err != nil {
		t.Fatal(err)
	}
	if settings.concurrency != 3 || settings.spoolBytes != 64*1024*1024 || settings.totalBytes != 128*1024*1024 || settings.tempDir != "/exports" {
		t.Fatalf("export settings=%#v", settings)
	}
	t.Setenv("EXPORT_TOTAL_SPOOL_LIMIT", "32Mi")
	if _, err := exportSettingsFromEnvironment(); err == nil {
		t.Fatal("aggregate export limit below the per-file limit was accepted")
	}
	t.Setenv("EXPORT_SPOOL_LIMIT", "not-a-size")
	if _, err := exportSettingsFromEnvironment(); err == nil {
		t.Fatal("malformed export byte limit was accepted")
	}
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

func TestShutdownServerClosesStoreOnlyAfterWorkers(t *testing.T) {
	closer := &blockingStoreCloser{started: make(chan struct{}), release: make(chan struct{})}
	workerStarted := make(chan struct{})
	releaseWorker := make(chan struct{})
	var workers sync.WaitGroup
	workers.Add(1)
	go func() {
		defer workers.Done()
		close(workerStarted)
		<-releaseWorker
	}()
	<-workerStarted
	done := make(chan error, 1)
	go func() { done <- shutdownServer(nil, nil, &workers, closer, time.Second) }()
	select {
	case <-closer.started:
		t.Fatal("ClickHouse closed while a controller/ingestion worker was still running")
	case <-time.After(25 * time.Millisecond):
	}
	close(releaseWorker)
	select {
	case <-closer.started:
	case err := <-done:
		t.Fatalf("shutdown returned without closing Store: %v", err)
	case <-time.After(time.Second):
		t.Fatal("Store was not closed after workers completed")
	}
	close(closer.release)
	if err := <-done; err != nil {
		t.Fatal(err)
	}
}

type shutdownBatchStore struct {
	written      chan int
	closeStarted chan struct{}
}

func (s *shutdownBatchStore) WriteBatch(ctx context.Context, packets []traffic.PacketRecord, _ []traffic.RawPacket, _ []traffic.ProtocolMessage) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	s.written <- len(packets)
	return nil
}

func (s *shutdownBatchStore) Close() error {
	close(s.closeStarted)
	return nil
}

func TestShutdownServerFlushesPendingIngestionWithLiveContextBeforeClose(t *testing.T) {
	store := &shutdownBatchStore{written: make(chan int, 1), closeStarted: make(chan struct{})}
	ingester := ingest.NewIngester(store, nil, ingest.Config{QueueSize: 1, BatchSize: 10, BatchInterval: time.Hour})
	input := make(chan capture.Packet, 1)
	input <- capture.Packet{SessionID: "s", Generation: 1, Sequence: 1, LinkType: 1, OriginalLength: 14, Data: make([]byte, 14)}
	captureContext, cancelCapture := context.WithCancel(context.Background())
	var workers sync.WaitGroup
	workers.Add(1)
	ingestDone := make(chan error, 1)
	go func() {
		defer workers.Done()
		ingestDone <- ingester.RunSessionWithOptions(captureContext, traffic.SessionMetadata{SessionID: "s"}, input, ingest.Options{
			StoreRaw: true, FinalFlushTimeout: time.Second,
			CancelCapture: func() {
				cancelCapture()
				close(input)
			},
		})
	}()
	cancelCapture()
	if err := shutdownServer(nil, nil, &workers, store, time.Second); err != nil {
		t.Fatalf("shutdown with pending batch: %v", err)
	}
	if err := <-ingestDone; err != nil {
		t.Fatalf("final ingestion flush: %v", err)
	}
	select {
	case count := <-store.written:
		if count != 1 {
			t.Fatalf("final write count=%d, want 1", count)
		}
	default:
		t.Fatal("pending batch was abandoned without a final write")
	}
	select {
	case <-store.closeStarted:
	default:
		t.Fatal("Store.Close was not called last")
	}
}
