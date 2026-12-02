package libpcap

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os/exec"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/kubenetworks/kubecap/internal/agent/target"
	"github.com/kubenetworks/kubecap/internal/capture"
)

const maxCaptureStderr = 64 << 10

var tcpdumpKernelDropPattern = regexp.MustCompile(`(?m)([0-9]+) packets dropped by (?:the )?kernel`)

type commandContextFunc func(context.Context, string, ...string) *exec.Cmd

type Engine struct {
	locator        target.TargetLocator
	commandContext commandContextFunc
	now            func() time.Time
	statsInterval  time.Duration
}

func New(locator target.TargetLocator) capture.Engine {
	return &Engine{locator: locator, commandContext: exec.CommandContext, now: time.Now, statsInterval: 5 * time.Second}
}

func (e *Engine) Run(ctx context.Context, req capture.Request, out chan<- capture.Event) error {
	info := capture.Info{
		Mode:           capture.ModeLibpcap,
		HostInterface:  req.Interface,
		FallbackReason: req.FallbackReason,
	}
	if err := emitEvent(ctx, out, capture.Event{Info: &info}); err != nil {
		return err
	}

	pid, err := e.locator.FindPID(req.ContainerID)
	if err != nil {
		return fmt.Errorf("find capture target: %w", err)
	}
	namespace := e.locator.NetworkNamespace(pid)
	args := []string{
		"--net=" + namespace,
		"tcpdump",
		"-U",
		"--immediate-mode",
		"-i", req.Interface,
	}
	// gopacket v1's LinkType is uint8 and has no SLL2 decoder. Request the
	// widely supported cooked-v1 format instead of truncating SLL2 (276).
	if req.Interface == "any" {
		args = append(args, "-y", "LINUX_SLL")
	}
	args = append(args,
		"-s", strconv.Itoa(req.SnapLen),
		"-w", "-",
		"--",
	)
	filter := CombineFilters(req.BPFFilter, FilterToBPF(req.Filter))
	if filter != "" {
		args = append(args, filter)
	}

	cmd := e.commandContext(ctx, "nsenter", args...)
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		return fmt.Errorf("create tcpdump stdout pipe: %w", err)
	}
	stderr := &boundedBuffer{limit: maxCaptureStderr}
	cmd.Stderr = stderr
	if err := cmd.Start(); err != nil {
		return fmt.Errorf("start tcpdump: %w", err)
	}

	limiter := capture.NewRateLimiter(req.MaxPacketsPerSecond, req.MaxBytesPerSecond)
	var statsMu sync.Mutex
	var stats capture.Stats
	snapshotStats := func() capture.Stats {
		statsMu.Lock()
		defer statsMu.Unlock()
		return stats
	}
	statsInterval := e.statsInterval
	if statsInterval <= 0 {
		statsInterval = 5 * time.Second
	}
	statsTicker := time.NewTicker(statsInterval)
	statsStop := make(chan struct{})
	statsWorkerDone := make(chan struct{})
	go func() {
		defer close(statsWorkerDone)
		for {
			select {
			case <-statsStop:
				return
			case <-statsTicker.C:
				current := snapshotStats()
				// Stats are cumulative; if a consumer is not ready, the next
				// snapshot carries the same counters without delaying tcpdump cleanup.
				select {
				case out <- capture.Event{Stats: &current}:
				case <-statsStop:
					return
				default:
				}
			}
		}
	}()
	defer func() {
		statsTicker.Stop()
		close(statsStop)
		<-statsWorkerDone
		current := snapshotStats()
		// RPC cancellation drains the engine channel before returning. Keep the
		// terminal write live after cancellation, but bound an abandoned consumer
		// by the same ten-second Agent cleanup budget.
		finalCtx, cancelFinal := context.WithTimeout(context.WithoutCancel(ctx), 10*time.Second)
		defer cancelFinal()
		_ = emitEvent(finalCtx, out, capture.Event{Stats: &current})
	}()

	readerDone := make(chan struct{})
	go func() {
		select {
		case <-ctx.Done():
			_ = stdout.Close()
		case <-readerDone:
		}
	}()
	now := e.now
	if now == nil {
		now = time.Now
	}
	readErr := ReadPCAP(stdout, req.SessionID, req.Generation, func(packet capture.Packet) error {
		decision := limiter.Allow(now(), uint64(packet.OriginalLength))
		statsMu.Lock()
		stats.Received++
		if !decision.Allowed {
			stats.RateDropped++
			if decision.PacketLimited {
				stats.PacketRateDropped++
			}
			if decision.ByteLimited {
				stats.ByteRateDropped++
			}
		}
		statsMu.Unlock()
		if !decision.Allowed {
			return nil
		}
		if err := emitEvent(ctx, out, capture.Event{Packet: &packet}); err != nil {
			return err
		}
		statsMu.Lock()
		stats.Sent++
		statsMu.Unlock()
		return nil
	})
	close(readerDone)
	_ = stdout.Close()
	cleanupKill := false
	if readErr != nil && ctx.Err() == nil {
		cleanupKill = cmd.Process.Kill() == nil
	}
	waitErr := cmd.Wait()
	if match := tcpdumpKernelDropPattern.FindStringSubmatch(stderr.String()); len(match) == 2 {
		if dropped, parseErr := strconv.ParseUint(match[1], 10, 64); parseErr == nil && dropped > 0 {
			statsMu.Lock()
			stats.RingBufferDropped += dropped
			statsMu.Unlock()
		}
	}

	if ctx.Err() != nil {
		return ctx.Err()
	}
	if cleanupKill && processWasKilled(waitErr) {
		return fmt.Errorf("read tcpdump PCAP: %w", readErr)
	}
	if waitErr != nil {
		if diagnostic := strings.TrimSpace(stderr.String()); diagnostic != "" {
			return fmt.Errorf("tcpdump: %w: %s", waitErr, diagnostic)
		}
		return fmt.Errorf("tcpdump: %w", waitErr)
	}
	if readErr != nil && !errors.Is(readErr, io.EOF) {
		return fmt.Errorf("read tcpdump PCAP: %w", readErr)
	}
	return errors.New("unexpected tcpdump exit")
}

func processWasKilled(err error) bool {
	var exitErr *exec.ExitError
	if !errors.As(err, &exitErr) {
		return false
	}
	status, ok := exitErr.ProcessState.Sys().(syscall.WaitStatus)
	return ok && status.Signaled() && status.Signal() == syscall.SIGKILL
}

func emitEvent(ctx context.Context, out chan<- capture.Event, event capture.Event) error {
	select {
	case out <- event:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

type boundedBuffer struct {
	buffer bytes.Buffer
	limit  int
}

func (b *boundedBuffer) Write(p []byte) (int, error) {
	n := len(p)
	remaining := b.limit - b.buffer.Len()
	if remaining <= 0 {
		return n, nil
	}
	if len(p) > remaining {
		p = p[:remaining]
	}
	_, _ = b.buffer.Write(p)
	return n, nil
}

func (b *boundedBuffer) String() string {
	return b.buffer.String()
}

var _ io.Writer = (*boundedBuffer)(nil)
var _ capture.Engine = (*Engine)(nil)
