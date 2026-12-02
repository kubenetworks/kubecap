package libpcap

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/google/gopacket/layers"
	"github.com/google/gopacket/pcapgo"
	"github.com/kubenetworks/kubecap/internal/agent/target"
	"github.com/kubenetworks/kubecap/internal/capture"
)

func TestEngineRun(t *testing.T) {
	out := make(chan capture.Event, 16)
	locator := &fakeLocator{pid: 42, namespace: "/proc/42/ns/net"}
	locator.beforeFind = func() {
		if len(out) != 1 {
			t.Errorf("FindPID called before initial Info; queued events = %d", len(out))
		}
	}
	engine := New(locator).(*Engine)
	helper := &helperCommand{}
	engine.commandContext = helper.commandContext("pcap", "")
	req := capture.Request{
		SessionID:      "session",
		Generation:     2,
		ContainerID:    "containerd://container",
		Interface:      "eth0",
		SnapLen:        128,
		FallbackReason: "eBPF unavailable",
		Filter: capture.Filter{
			Protocols:        []string{"TCP"},
			DestinationPorts: []capture.PortRange{{First: 80, Last: 80}},
		},
	}
	if err := engine.Run(context.Background(), req, out); err == nil || err.Error() != "unexpected tcpdump exit" {
		t.Fatalf("Run() error = %v; want unexpected tcpdump exit", err)
	}
	if locator.gotContainerID != req.ContainerID || locator.gotNamespacePID != 42 {
		t.Fatalf("locator calls = container %q, PID %d; want %q, 42", locator.gotContainerID, locator.gotNamespacePID, req.ContainerID)
	}
	if helper.name != "nsenter" {
		t.Fatalf("command = %q; want nsenter", helper.name)
	}
	wantArgs := []string{
		"--net=/proc/42/ns/net", "tcpdump", "-U", "--immediate-mode",
		"-i", "eth0", "-s", "128", "-w", "-", "--",
		"(tcp) and ((dst port 80))",
	}
	if !reflect.DeepEqual(helper.args, wantArgs) {
		t.Fatalf("arguments = %#v; want %#v", helper.args, wantArgs)
	}
	if len(out) != 3 {
		t.Fatalf("events = %d; want Info, Packet, and final Stats", len(out))
	}
	infoEvent := <-out
	wantInfo := capture.Info{Mode: capture.ModeLibpcap, HostInterface: "eth0", FallbackReason: "eBPF unavailable"}
	if infoEvent.Info == nil || *infoEvent.Info != wantInfo || infoEvent.Packet != nil {
		t.Fatalf("initial event = %#v; want %#v", infoEvent, wantInfo)
	}
	packetEvent := <-out
	if packetEvent.Info != nil || packetEvent.Packet == nil {
		t.Fatalf("second event = %#v; want packet", packetEvent)
	}
	packet := *packetEvent.Packet
	if packet.SessionID != "session" || packet.Generation != 2 || packet.Sequence != 1 ||
		packet.Timestamp.UnixNano() != time.Unix(12, 34).UnixNano() ||
		packet.LinkType != uint16(layers.LinkTypeEthernet) || packet.Direction != capture.DirectionUnknown ||
		packet.OriginalLength != 4 || !reflect.DeepEqual(packet.Data, []byte{0, 1, 2, 3}) {
		t.Fatalf("packet = %#v; want converted helper PCAP packet", packet)
	}
	final := <-out
	if final.Stats == nil || final.Stats.Received != 1 || final.Stats.Sent != 1 {
		t.Fatalf("final event=%#v, want cumulative Stats", final)
	}
}

func TestEngineUsesOriginalBPFFilter(t *testing.T) {
	locator := &fakeLocator{pid: 42, namespace: "/proc/42/ns/net"}
	engine := New(locator).(*Engine)
	helper := &helperCommand{}
	engine.commandContext = helper.commandContext("pcap", "")
	out := make(chan capture.Event, 16)
	req := capture.Request{
		SessionID:   "session",
		Generation:  1,
		ContainerID: "containerd://container",
		Interface:   "any",
		SnapLen:     0,
		BPFFilter:   "tcp dst port 443 and (host 192.0.2.1 or host 192.0.2.2)",
		Filter:      capture.Filter{Protocols: []string{"udp"}},
	}
	if err := engine.Run(context.Background(), req, out); err == nil || err.Error() != "unexpected tcpdump exit" {
		t.Fatalf("Run() error = %v; want unexpected tcpdump exit", err)
	}
	if got := strings.Join(helper.args, " "); !strings.Contains(got, "-i any -y LINUX_SLL -s 0") {
		t.Fatalf("any-interface arguments = %q; want explicit LINUX_SLL before snapLen", got)
	}
	if got := helper.args[len(helper.args)-1]; got != "("+req.BPFFilter+") and ((udp))" {
		t.Fatalf("BPF argument = %q; want safely parenthesized raw AND structured filter", got)
	}
	if got := helper.args[len(helper.args)-2]; got != "--" {
		t.Fatalf("argument before BPF = %q; want --", got)
	}
}

func TestEngineAppliesPacketAndByteLimitsWithFinalStats(t *testing.T) {
	for _, test := range []struct {
		name                           string
		packetRate, byteRate           uint64
		wantSent, wantRate             uint64
		wantPacketDrops, wantByteDrops uint64
	}{
		{name: "fractional packets", packetRate: 1, byteRate: 100, wantSent: 2, wantRate: 1, wantPacketDrops: 1},
		{name: "bytes", packetRate: 100, byteRate: 4, wantSent: 2, wantRate: 1, wantByteDrops: 1},
	} {
		t.Run(test.name, func(t *testing.T) {
			engine := New(&fakeLocator{pid: 42, namespace: "/proc/42/ns/net"}).(*Engine)
			helper := &helperCommand{}
			engine.commandContext = helper.commandContext("three-pcap", "")
			start := time.Unix(100, 0)
			arrivals := []time.Time{start, start.Add(500 * time.Millisecond), start.Add(time.Second)}
			arrival := 0
			engine.now = func() time.Time {
				now := arrivals[arrival]
				arrival++
				return now
			}
			out := make(chan capture.Event, 16)
			err := engine.Run(context.Background(), capture.Request{
				SessionID: "session", Generation: 1, ContainerID: "containerd://container", Interface: "any", SnapLen: 2048,
				MaxPacketsPerSecond: test.packetRate, MaxBytesPerSecond: test.byteRate,
			}, out)
			if err == nil || err.Error() != "unexpected tcpdump exit" {
				t.Fatalf("Run error=%v", err)
			}
			var packets int
			var final *capture.Stats
			for len(out) > 0 {
				event := <-out
				if event.Packet != nil {
					packets++
				}
				if event.Stats != nil {
					final = event.Stats
				}
			}
			if packets != int(test.wantSent) || final == nil || final.Received != 3 || final.Sent != test.wantSent || final.RateDropped != test.wantRate || final.PacketRateDropped != test.wantPacketDrops || final.ByteRateDropped != test.wantByteDrops {
				t.Fatalf("packets=%d final=%#v, want sent=%d drops=%d/%d", packets, final, test.wantSent, test.wantPacketDrops, test.wantByteDrops)
			}
		})
	}
}

func TestEngineDeliversFinalStatsAfterFullOutputIsDrained(t *testing.T) {
	engine := New(&fakeLocator{pid: 42, namespace: "/proc/42/ns/net"}).(*Engine)
	helper := &helperCommand{}
	engine.commandContext = helper.commandContext("pcap", "")
	out := make(chan capture.Event, 1)
	done := make(chan error, 1)
	go func() {
		done <- engine.Run(context.Background(), capture.Request{SessionID: "session", Generation: 1, ContainerID: "containerd://container", Interface: "any", SnapLen: 2048}, out)
	}()
	if event := <-out; event.Info == nil {
		t.Fatalf("first event=%#v, want Info", event)
	}
	// Let the packet occupy the sole output slot before the terminal snapshot.
	time.Sleep(20 * time.Millisecond)
	if event := <-out; event.Packet == nil {
		t.Fatalf("second event=%#v, want Packet", event)
	}
	if err := <-done; err == nil {
		t.Fatal("clean tcpdump exit was not reported")
	}
	select {
	case event := <-out:
		if event.Stats == nil || event.Stats.Received != 1 || event.Stats.Sent != 1 {
			t.Fatalf("terminal event=%#v, want cumulative Stats", event)
		}
	default:
		t.Fatal("terminal Stats was silently discarded when output was initially full")
	}
}

func TestEngineEmitsPeriodicAndFinalStats(t *testing.T) {
	engine := New(&fakeLocator{pid: 42, namespace: "/proc/42/ns/net"}).(*Engine)
	helper := &helperCommand{}
	engine.commandContext = helper.commandContext("pcap-pause", "")
	engine.statsInterval = 5 * time.Millisecond
	out := make(chan capture.Event, 64)
	done := make(chan error, 1)
	go func() {
		done <- engine.Run(context.Background(), capture.Request{SessionID: "session", Generation: 1, ContainerID: "containerd://container", Interface: "any", SnapLen: 2048}, out)
	}()
	var stats []capture.Stats
collect:
	for {
		select {
		case event := <-out:
			if event.Stats != nil {
				stats = append(stats, *event.Stats)
			}
		case <-done:
			for len(out) > 0 {
				if event := <-out; event.Stats != nil {
					stats = append(stats, *event.Stats)
				}
			}
			break collect
		}
	}
	if len(stats) < 2 {
		t.Fatalf("Stats events=%d, want periodic and terminal", len(stats))
	}
	last := stats[len(stats)-1]
	if last.Received != 1 || last.Sent != 1 {
		t.Fatalf("terminal Stats=%#v", last)
	}
}

func TestEngineReportsTerminalTcpdumpKernelDrops(t *testing.T) {
	engine := New(&fakeLocator{pid: 42, namespace: "/proc/42/ns/net"}).(*Engine)
	helper := &helperCommand{}
	engine.commandContext = helper.commandContext("kernel-drops", "")
	out := make(chan capture.Event, 16)
	if err := engine.Run(context.Background(), capture.Request{SessionID: "session", Generation: 1, ContainerID: "containerd://container", Interface: "any", SnapLen: 2048}, out); err == nil {
		t.Fatal("clean tcpdump exit was not reported")
	}
	var final *capture.Stats
	for len(out) > 0 {
		if event := <-out; event.Stats != nil {
			final = event.Stats
		}
	}
	if final == nil || final.Received != 1 || final.Sent != 1 || final.RingBufferDropped != 3 {
		t.Fatalf("terminal Stats=%#v, want three tcpdump kernel drops", final)
	}
}

func TestEngineCleanExitIsUnexpected(t *testing.T) {
	locator := &fakeLocator{pid: 42, namespace: "/proc/42/ns/net"}
	engine := New(locator).(*Engine)
	helper := &helperCommand{}
	engine.commandContext = helper.commandContext("pcap", "")
	err := engine.Run(context.Background(), capture.Request{
		SessionID: "session", Generation: 1, ContainerID: "containerd://container", Interface: "any", SnapLen: 2048,
	}, make(chan capture.Event, 16))
	if err == nil || err.Error() != "unexpected tcpdump exit" {
		t.Fatalf("Run() error = %v; want unexpected tcpdump exit", err)
	}
}

func TestEnginePreservesReadFailureAfterCleanup(t *testing.T) {
	locator := &fakeLocator{pid: 42, namespace: "/proc/42/ns/net"}
	engine := New(locator).(*Engine)
	helper := &helperCommand{}
	engine.commandContext = helper.commandContext("truncated", "")
	err := engine.Run(context.Background(), capture.Request{
		SessionID: "session", Generation: 1, ContainerID: "containerd://container", Interface: "any", SnapLen: 2048,
	}, make(chan capture.Event, 16))
	if !errors.Is(err, io.ErrUnexpectedEOF) {
		t.Fatalf("Run() error = %v; want wrapped io.ErrUnexpectedEOF after cleanup kill", err)
	}
	if helper.cmd == nil || helper.cmd.ProcessState == nil {
		t.Fatal("Run() returned without waiting for cleanup kill")
	}
}

func TestEngineCancellationTerminatesProcess(t *testing.T) {
	started := t.TempDir() + "/started"
	locator := &fakeLocator{pid: 42, namespace: "/proc/42/ns/net"}
	engine := New(locator).(*Engine)
	helper := &helperCommand{cancelCalled: make(chan struct{})}
	engine.commandContext = helper.commandContext("block", started)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() {
		done <- engine.Run(ctx, capture.Request{
			SessionID: "session", Generation: 1, ContainerID: "containerd://container", Interface: "any", SnapLen: 2048,
		}, make(chan capture.Event, 16))
	}()
	waitForFile(t, started)
	cancel()
	select {
	case <-helper.cancelCalled:
	case <-time.After(3 * time.Second):
		t.Fatal("context cancellation did not invoke process termination")
	}
	select {
	case err := <-done:
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("Run() error = %v; want context.Canceled", err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("Run() did not return after cancellation")
	}
	if helper.cmd == nil || helper.cmd.ProcessState == nil {
		t.Fatal("Run() returned without waiting for the terminated helper process")
	}
}

func TestEngineUnexpectedExitIncludesStderr(t *testing.T) {
	locator := &fakeLocator{pid: 42, namespace: "/proc/42/ns/net"}
	engine := New(locator).(*Engine)
	helper := &helperCommand{}
	engine.commandContext = helper.commandContext("diagnostic", "")
	out := make(chan capture.Event, 16)
	err := engine.Run(context.Background(), capture.Request{
		SessionID: "session", Generation: 1, ContainerID: "containerd://container", Interface: "any", SnapLen: 2048,
	}, out)
	if err == nil || !strings.HasSuffix(err.Error(), "tcpdump: permission denied") {
		t.Fatalf("Run() error = %v; want trimmed tcpdump stderr", err)
	}
	var exitErr *exec.ExitError
	if !errors.As(err, &exitErr) {
		t.Fatalf("Run() error = %v; want wrapped *exec.ExitError", err)
	}
	if len(out) != 2 {
		t.Fatalf("events = %d; want initial Info and terminal Stats", len(out))
	}
}

func TestEngineBoundsStderr(t *testing.T) {
	locator := &fakeLocator{pid: 42, namespace: "/proc/42/ns/net"}
	engine := New(locator).(*Engine)
	helper := &helperCommand{}
	engine.commandContext = helper.commandContext("oversized", "")
	err := engine.Run(context.Background(), capture.Request{
		SessionID: "session", Generation: 1, ContainerID: "containerd://container", Interface: "any", SnapLen: 2048,
	}, make(chan capture.Event, 16))
	if err == nil {
		t.Fatal("Run() succeeded; want helper-process failure")
	}
	message := err.Error()
	separator := strings.LastIndex(message, ": ")
	if separator < 0 {
		t.Fatalf("Run() error has no diagnostic: %q", message)
	}
	diagnostic := message[separator+2:]
	if len(diagnostic) != 64<<10 || strings.Trim(diagnostic, "x") != "" {
		t.Fatalf("Run() retained invalid stderr diagnostic of %d bytes: %q", len(diagnostic), err)
	}
}

func TestLibpcapEngineHelperProcess(t *testing.T) {
	if os.Getenv("GO_WANT_LIBPCAP_ENGINE_HELPER") != "1" {
		return
	}
	switch os.Getenv("LIBPCAP_ENGINE_HELPER_MODE") {
	case "pcap":
		writer := pcapgo.NewWriterNanos(os.Stdout)
		if err := writer.WriteFileHeader(65535, layers.LinkTypeEthernet); err != nil {
			os.Exit(2)
		}
		payload := []byte{0, 1, 2, 3}
		if err := writer.WritePacket(gopacketCaptureInfo(time.Unix(12, 34), len(payload)), payload); err != nil {
			os.Exit(2)
		}
		os.Exit(0)
	case "three-pcap":
		writer := pcapgo.NewWriterNanos(os.Stdout)
		if err := writer.WriteFileHeader(65535, layers.LinkTypeEthernet); err != nil {
			os.Exit(2)
		}
		for sequence := 0; sequence < 3; sequence++ {
			payload := []byte{0, 1, 2, 3}
			if err := writer.WritePacket(gopacketCaptureInfo(time.Unix(12, int64(sequence)), len(payload)), payload); err != nil {
				os.Exit(2)
			}
		}
		os.Exit(0)
	case "kernel-drops":
		writer := pcapgo.NewWriterNanos(os.Stdout)
		if err := writer.WriteFileHeader(65535, layers.LinkTypeEthernet); err != nil {
			os.Exit(2)
		}
		if err := writer.WritePacket(gopacketCaptureInfo(time.Unix(12, 34), 4), []byte{0, 1, 2, 3}); err != nil {
			os.Exit(2)
		}
		_, _ = fmt.Fprintln(os.Stderr, "4 packets captured\n5 packets received by filter\n3 packets dropped by kernel")
		os.Exit(0)
	case "pcap-pause":
		writer := pcapgo.NewWriterNanos(os.Stdout)
		if err := writer.WriteFileHeader(65535, layers.LinkTypeEthernet); err != nil {
			os.Exit(2)
		}
		payload := []byte{0, 1, 2, 3}
		if err := writer.WritePacket(gopacketCaptureInfo(time.Unix(12, 34), len(payload)), payload); err != nil {
			os.Exit(2)
		}
		time.Sleep(30 * time.Millisecond)
		os.Exit(0)
	case "truncated":
		var data bytes.Buffer
		writer := pcapgo.NewWriterNanos(&data)
		if err := writer.WriteFileHeader(65535, layers.LinkTypeEthernet); err != nil {
			os.Exit(2)
		}
		payload := []byte{0, 1, 2, 3}
		if err := writer.WritePacket(gopacketCaptureInfo(time.Unix(12, 34), len(payload)), payload); err != nil {
			os.Exit(2)
		}
		truncated := data.Bytes()[:data.Len()-2]
		if _, err := os.Stdout.Write(truncated); err != nil {
			os.Exit(2)
		}
		_ = os.Stdout.Close()
		for {
			time.Sleep(time.Hour)
		}
	case "block":
		if err := os.WriteFile(os.Getenv("LIBPCAP_ENGINE_HELPER_STARTED"), []byte(fmt.Sprint(os.Getpid())), 0o600); err != nil {
			os.Exit(2)
		}
		for {
			time.Sleep(time.Hour)
		}
	case "diagnostic":
		_, _ = os.Stderr.WriteString("\n  tcpdump: permission denied  \n")
		os.Exit(7)
	case "oversized":
		_, _ = os.Stderr.WriteString(strings.Repeat("x", 70<<10))
		os.Exit(7)
	default:
		os.Exit(2)
	}
}

type fakeLocator struct {
	pid             int
	namespace       string
	gotContainerID  string
	gotNamespacePID int
	beforeFind      func()
}

func (l *fakeLocator) FindPID(containerID string) (int, error) {
	if l.beforeFind != nil {
		l.beforeFind()
	}
	l.gotContainerID = containerID
	return l.pid, nil
}

func (l *fakeLocator) NetworkNamespace(pid int) string {
	l.gotNamespacePID = pid
	return l.namespace
}

func (l *fakeLocator) HostInterface(context.Context, int) (target.HostInterface, error) {
	return target.HostInterface{}, errors.New("HostInterface must not be called by libpcap")
}

type helperCommand struct {
	name         string
	args         []string
	cmd          *exec.Cmd
	cancelCalled chan struct{}
	cancelOnce   sync.Once
}

func (h *helperCommand) commandContext(mode, started string) func(context.Context, string, ...string) *exec.Cmd {
	return func(ctx context.Context, name string, args ...string) *exec.Cmd {
		h.name = name
		h.args = append([]string(nil), args...)
		helperArgs := []string{"-test.run=^TestLibpcapEngineHelperProcess$", "--", name}
		helperArgs = append(helperArgs, args...)
		cmd := exec.CommandContext(ctx, os.Args[0], helperArgs...)
		cmd.Env = append(os.Environ(),
			"GO_WANT_LIBPCAP_ENGINE_HELPER=1",
			"LIBPCAP_ENGINE_HELPER_MODE="+mode,
			"LIBPCAP_ENGINE_HELPER_STARTED="+started,
		)
		if h.cancelCalled != nil {
			terminate := cmd.Cancel
			cmd.Cancel = func() error {
				h.cancelOnce.Do(func() { close(h.cancelCalled) })
				return terminate()
			}
		}
		h.cmd = cmd
		return cmd
	}
}

func waitForFile(t *testing.T, path string) {
	t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if _, err := os.Stat(path); err == nil {
			return
		} else if !os.IsNotExist(err) {
			t.Fatal(err)
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("helper did not create %s", path)
}
