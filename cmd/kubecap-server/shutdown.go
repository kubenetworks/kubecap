package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"sync"
	"time"
)

// shutdownServer uses one budget for HTTP, admin, controller workers, and the
// ClickHouse connection. All blocking operations remain observable after their
// goroutines are left to finish, but cannot delay process termination.
func shutdownServer(application, admin *http.Server, workers *sync.WaitGroup, store io.Closer, timeout time.Duration) error {
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	results := make(chan error, 3)
	operations := 0
	if application != nil {
		operations++
		go func() { results <- application.Shutdown(ctx) }()
	}
	if admin != nil {
		operations++
		go func() { results <- admin.Shutdown(ctx) }()
	}
	if store != nil {
		operations++
		go func() { results <- store.Close() }()
	}
	var cleanupErr error
	for range operations {
		select {
		case err := <-results:
			cleanupErr = errors.Join(cleanupErr, err)
		case <-ctx.Done():
			return errors.Join(cleanupErr, fmt.Errorf("Server cleanup exceeded %s", timeout))
		}
	}
	waited := make(chan struct{})
	go func() { workers.Wait(); close(waited) }()
	select {
	case <-waited:
		return cleanupErr
	case <-ctx.Done():
		return errors.Join(cleanupErr, fmt.Errorf("Server cleanup exceeded %s waiting for controller workers", timeout))
	}
}

func closeStoreWithin(store io.Closer, timeout time.Duration) error {
	if store == nil {
		return nil
	}
	closed := make(chan error, 1)
	go func() { closed <- store.Close() }()
	timer := time.NewTimer(timeout)
	defer timer.Stop()
	select {
	case err := <-closed:
		return err
	case <-timer.C:
		return fmt.Errorf("Server cleanup exceeded %s during ClickHouse Store.Close", timeout)
	}
}
