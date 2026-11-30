package target

import (
	"bytes"
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
)

// TargetLocator finds the process and host network interface for a container.
type TargetLocator interface {
	FindPID(string) (int, error)
	NetworkNamespace(int) string
	HostInterface(context.Context, int) (HostInterface, error)
}

// CommandRunner executes a command and returns its standard output.
type CommandRunner func(context.Context, string, ...string) ([]byte, error)

// Locator discovers container network details from procfs and ip link output.
type Locator struct {
	ProcRoot   string
	RunCommand CommandRunner
}

var qualifiedID = regexp.MustCompile(`^[a-z0-9-]+://[a-f0-9]{64}$`)

func (l Locator) FindPID(qualified string) (int, error) {
	if !qualifiedID.MatchString(qualified) {
		return 0, fmt.Errorf("invalid runtime container ID")
	}
	id := strings.SplitN(qualified, "://", 2)[1]
	entries, err := os.ReadDir(l.ProcRoot)
	if err != nil {
		return 0, err
	}
	for _, entry := range entries {
		if !entry.IsDir() {
			continue
		}
		pid, err := strconv.Atoi(entry.Name())
		if err != nil {
			continue
		}
		data, err := os.ReadFile(filepath.Join(l.ProcRoot, entry.Name(), "cgroup"))
		if err != nil {
			continue
		}
		for _, line := range strings.Split(string(data), "\n") {
			for _, part := range strings.Split(line, "/") {
				base := strings.TrimSuffix(part, ".scope")
				for _, prefix := range []string{"", "containerd-", "cri-containerd-", "crio-", "docker-"} {
					if base == prefix+id {
						return pid, nil
					}
				}
			}
		}
	}
	return 0, fmt.Errorf("container %s not found", id)
}

func (l Locator) NetworkNamespace(pid int) string {
	return filepath.Join(l.ProcRoot, strconv.Itoa(pid), "ns", "net")
}

const maxCommandStderr = 64 << 10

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

func runCommand(ctx context.Context, name string, args ...string) ([]byte, error) {
	cmd := exec.CommandContext(ctx, name, args...)
	var stdout bytes.Buffer
	stderr := boundedBuffer{limit: maxCommandStderr}
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		if diagnostic := strings.TrimSpace(stderr.String()); diagnostic != "" {
			return nil, fmt.Errorf("%w: %s", err, diagnostic)
		}
		return nil, err
	}
	return stdout.Bytes(), nil
}

func (l Locator) HostInterface(ctx context.Context, pid int) (HostInterface, error) {
	run := l.RunCommand
	if run == nil {
		run = runCommand
	}
	output, err := run(ctx, "nsenter", "-t", strconv.Itoa(pid), "-n", "ip", "-o", "link", "show")
	if err != nil {
		return HostInterface{}, fmt.Errorf("list interfaces for PID %d: %w", pid, err)
	}
	for _, line := range strings.Split(string(output), "\n") {
		host, err := ParseHostInterface(line)
		if err != nil || host.Name == "lo" {
			continue
		}
		return host, nil
	}
	return HostInterface{}, fmt.Errorf("no host interface with a peer for PID %d", pid)
}
