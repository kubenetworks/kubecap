//go:build linux

package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"log"
	"net"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"time"

	"github.com/kubenetworks/kubecap/internal/agent"
	"github.com/kubenetworks/kubecap/internal/agent/ebpf"
	"github.com/kubenetworks/kubecap/internal/agent/libpcap"
	agentrpc "github.com/kubenetworks/kubecap/internal/agent/rpc"
	"github.com/kubenetworks/kubecap/internal/agent/target"
	"github.com/kubenetworks/kubecap/internal/capture"
	"google.golang.org/grpc"
)

const cleanupTimeout = 10 * time.Second

type hostInfo struct{ value capture.HostInfo }

func (h hostInfo) HostInfo(context.Context) (capture.HostInfo, error) { return h.value, nil }

func main() {
	listen := flag.String("listen", ":9443", "mTLS gRPC listen address")
	flag.Parse()
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if err := run(ctx, *listen); err != nil {
		log.Printf("kubecap-agent: %v", err)
		os.Exit(1)
	}
}

func run(ctx context.Context, listen string) error {
	tlsDir := environmentDefault("TLS_DIR", "/etc/kubecap/tls")
	locator := target.Locator{ProcRoot: environmentDefault("PROC_ROOT", "/proc")}
	ebpfEngine := ebpf.New(locator)
	libpcapEngine := libpcap.New(locator)
	_, btfErr := os.Stat("/sys/kernel/btf/vmlinux")
	_, tcpdumpErr := exec.LookPath("tcpdump")
	_, nsenterErr := exec.LookPath("nsenter")
	_, ipErr := exec.LookPath("ip")
	hasLibpcap := tcpdumpErr == nil && nsenterErr == nil && ipErr == nil
	engine := agent.Composite{EBPF: ebpfEngine, Libpcap: libpcapEngine, Capabilities: capture.Capabilities{EBPF: btfErr == nil, Libpcap: hasLibpcap}}
	kernel, _ := exec.CommandContext(ctx, "uname", "-r").Output()
	service := &agentrpc.Service{Engine: engine, Host: hostInfo{value: capture.HostInfo{
		Version: environmentDefault("KUBECAP_VERSION", "dev"), Node: os.Getenv("NODE_NAME"), Kernel: strings.TrimSpace(string(kernel)),
		Architecture: runtime.GOARCH, BTF: btfErr == nil, EBPF: btfErr == nil, Libpcap: hasLibpcap,
	}}}
	server, err := agentrpc.NewServer(service, filepath.Join(tlsDir, "ca.crt"), filepath.Join(tlsDir, "tls.crt"), filepath.Join(tlsDir, "tls.key"))
	if err != nil {
		return err
	}
	listener, err := net.Listen("tcp", listen)
	if err != nil {
		return fmt.Errorf("listen for Agent gRPC: %w", err)
	}
	serveDone := make(chan error, 1)
	go func() { serveDone <- server.Serve(listener) }()
	var runErr error
	select {
	case <-ctx.Done():
	case runErr = <-serveDone:
		if errors.Is(runErr, grpc.ErrServerStopped) {
			runErr = nil
		}
	}
	if ctx.Err() != nil || runErr == nil {
		gracefulDone := make(chan struct{})
		go func() { server.GracefulStop(); close(gracefulDone) }()
		select {
		case <-gracefulDone:
		case <-time.After(cleanupTimeout):
			server.Stop()
			<-gracefulDone
			runErr = errors.Join(runErr, fmt.Errorf("graceful gRPC shutdown exceeded 10 seconds"))
		}
	}
	var closeErr error
	if closer, ok := ebpfEngine.(interface{ Close() error }); ok {
		closeErr = closer.Close()
	}
	return errors.Join(runErr, closeErr)
}

func environmentDefault(name, fallback string) string {
	if value := os.Getenv(name); value != "" {
		return value
	}
	return fallback
}
