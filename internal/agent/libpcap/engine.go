package libpcap

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os/exec"
	"strconv"
	"strings"
	"syscall"

	"github.com/kubenetworks/kubecap/internal/agent/target"
	"github.com/kubenetworks/kubecap/internal/capture"
)

const maxCaptureStderr = 64 << 10

type commandContextFunc func(context.Context, string, ...string) *exec.Cmd

type Engine struct {
	locator        target.TargetLocator
	commandContext commandContextFunc
}

func New(locator target.TargetLocator) capture.Engine {
	return &Engine{locator: locator, commandContext: exec.CommandContext}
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
	filter := req.BPFFilter
	if filter == "" {
		filter = FilterToBPF(req.Filter)
	}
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

	readerDone := make(chan struct{})
	go func() {
		select {
		case <-ctx.Done():
			_ = stdout.Close()
		case <-readerDone:
		}
	}()
	readErr := ReadPCAP(stdout, req.SessionID, req.Generation, func(packet capture.Packet) error {
		return emitEvent(ctx, out, capture.Event{Packet: &packet})
	})
	close(readerDone)
	_ = stdout.Close()
	cleanupKill := false
	if readErr != nil && ctx.Err() == nil {
		cleanupKill = cmd.Process.Kill() == nil
	}
	waitErr := cmd.Wait()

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
