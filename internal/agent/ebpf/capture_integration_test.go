//go:build linux

package ebpf

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"testing"
	"time"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/ringbuf"
	"github.com/cilium/ebpf/rlimit"
	"github.com/google/uuid"
	"github.com/kubenetworks/kubecap/internal/capture"
	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"
)

func TestVethCapture(t *testing.T) {
	if os.Getenv("KUBECAP_EBPF_TEST") != "1" {
		t.Skip("set KUBECAP_EBPF_TEST=1 on a privileged Linux host to run eBPF integration tests")
	}
	if err := rlimit.RemoveMemlock(); err != nil {
		t.Fatalf("remove memlock limit: %v", err)
	}

	t.Run("directions snap length and non-IP", testDirectionsAndNonIP)
	t.Run("kernel filters and malformed packets", testKernelFilters)
	t.Run("token refill and rate drops", testTokenRefill)
	t.Run("fractional token refill", testFractionalTokenRefill)
	t.Run("ring buffer drops", testRingBufferDrops)
}

type vethCapture struct {
	host, peer *net.Interface
	objects    bpfObjects
	qdisc      *netlink.Clsact
	ingress    *netlink.BpfFilter
	egress     *netlink.BpfFilter
	reader     *ringbuf.Reader
	records    chan ringbuf.Record
	readErrors chan error
	hostFD     int
	peerFD     int
}

func newVethCapture(t *testing.T, readEvents bool) *vethCapture {
	t.Helper()
	suffix := os.Getpid()
	hostName := fmt.Sprintf("kceh%d", suffix)
	peerName := fmt.Sprintf("kcep%d", suffix)
	runIP(t, "link", "add", hostName, "type", "veth", "peer", "name", peerName)
	c := &vethCapture{hostFD: -1, peerFD: -1}
	t.Cleanup(func() {
		if c.reader != nil {
			_ = c.reader.Close()
		}
		if c.ingress != nil {
			if err := netlink.FilterDel(c.ingress); err != nil {
				t.Errorf("detach legacy ingress: %v", err)
			}
		}
		if c.egress != nil {
			if err := netlink.FilterDel(c.egress); err != nil {
				t.Errorf("detach legacy egress: %v", err)
			}
		}
		if c.qdisc != nil {
			if err := netlink.QdiscDel(c.qdisc); err != nil {
				t.Errorf("delete clsact qdisc: %v", err)
			}
		}
		_ = c.objects.Close()
		if c.hostFD >= 0 {
			_ = unix.Close(c.hostFD)
		}
		if c.peerFD >= 0 {
			_ = unix.Close(c.peerFD)
		}
		_ = exec.Command("ip", "link", "del", hostName).Run()
	})
	for _, name := range []string{hostName, peerName} {
		path := fmt.Sprintf("/proc/sys/net/ipv6/conf/%s/disable_ipv6", name)
		if err := os.WriteFile(path, []byte("1\n"), 0o644); err != nil {
			t.Fatalf("disable IPv6 on %s: %v", name, err)
		}
	}
	runIP(t, "link", "set", "dev", hostName, "mtu", "9000")
	runIP(t, "link", "set", "dev", peerName, "mtu", "9000")
	runIP(t, "link", "set", "dev", hostName, "up")
	runIP(t, "link", "set", "dev", peerName, "up")
	var err error
	c.host, err = net.InterfaceByName(hostName)
	if err != nil {
		t.Fatal(err)
	}
	c.peer, err = net.InterfaceByName(peerName)
	if err != nil {
		t.Fatal(err)
	}
	if err := loadBpfObjects(&c.objects, nil); err != nil {
		t.Fatalf("load BPF objects: %v", err)
	}
	qdisc := &netlink.Clsact{QdiscAttrs: netlink.QdiscAttrs{
		LinkIndex: c.host.Index,
		Handle:    netlink.MakeHandle(0xffff, 0),
		Parent:    netlink.HANDLE_CLSACT,
	}}
	if err := netlink.QdiscAdd(qdisc); err != nil {
		t.Fatalf("add clsact qdisc: %v", err)
	}
	c.qdisc = qdisc
	ingress := &netlink.BpfFilter{
		FilterAttrs: netlink.FilterAttrs{
			LinkIndex: c.host.Index,
			Parent:    netlink.HANDLE_MIN_INGRESS,
			Handle:    netlink.MakeHandle(0, 1),
			Protocol:  unix.ETH_P_ALL,
			Priority:  1,
		},
		Fd:           c.objects.CaptureIngress.FD(),
		Name:         "capture_ingress",
		DirectAction: true,
	}
	if err := netlink.FilterAdd(ingress); err != nil {
		t.Fatalf("attach legacy ingress: %v", err)
	}
	c.ingress = ingress
	egress := &netlink.BpfFilter{
		FilterAttrs: netlink.FilterAttrs{
			LinkIndex: c.host.Index,
			Parent:    netlink.HANDLE_MIN_EGRESS,
			Handle:    netlink.MakeHandle(0, 1),
			Protocol:  unix.ETH_P_ALL,
			Priority:  1,
		},
		Fd:           c.objects.CaptureEgress.FD(),
		Name:         "capture_egress",
		DirectAction: true,
	}
	if err := netlink.FilterAdd(egress); err != nil {
		t.Fatalf("attach legacy egress: %v", err)
	}
	c.egress = egress
	c.hostFD = packetSocket(t, c.host.Index)
	c.peerFD = packetSocket(t, c.peer.Index)
	if readEvents {
		c.reader, err = ringbuf.NewReader(c.objects.Events)
		if err != nil {
			t.Fatal(err)
		}
		c.records = make(chan ringbuf.Record, 128)
		c.readErrors = make(chan error, 1)
		go func() {
			for {
				record, err := c.reader.Read()
				if err != nil {
					if !errors.Is(err, ringbuf.ErrClosed) {
						c.readErrors <- err
					}
					return
				}
				c.records <- record
			}
		}()
	}
	return c
}

func runIP(t *testing.T, args ...string) {
	t.Helper()
	if output, err := exec.Command("ip", args...).CombinedOutput(); err != nil {
		t.Fatalf("ip %v: %v: %s", args, err, output)
	}
}

func packetSocket(t *testing.T, ifindex int) int {
	t.Helper()
	fd, err := unix.Socket(unix.AF_PACKET, unix.SOCK_RAW, int(htons(unix.ETH_P_ALL)))
	if err != nil {
		t.Fatal(err)
	}
	if err := unix.Bind(fd, &unix.SockaddrLinklayer{Protocol: htons(unix.ETH_P_ALL), Ifindex: ifindex}); err != nil {
		_ = unix.Close(fd)
		t.Fatal(err)
	}
	return fd
}

func htons(value uint16) uint16 {
	return value<<8 | value>>8
}

func integrationRequest() capture.Request {
	return capture.Request{
		SessionID:           testSessionID,
		Generation:          9,
		ContainerID:         "containerd://integration",
		SnapLen:             128,
		MaxPacketsPerSecond: 1_000_000,
		MaxBytesPerSecond:   1_000_000_000,
	}
}

func (c *vethCapture) configure(t *testing.T, req capture.Request) {
	t.Helper()
	cfg, err := configFromRequest(req)
	if err != nil {
		t.Fatal(err)
	}
	if err := c.objects.Sessions.Update(uint32(c.host.Index), cfg, ebpf.UpdateAny); err != nil {
		t.Fatalf("update session: %v", err)
	}
}

func (c *vethCapture) send(t *testing.T, fromPeer bool, frame []byte) {
	t.Helper()
	fd, ifindex := c.hostFD, c.host.Index
	if fromPeer {
		fd, ifindex = c.peerFD, c.peer.Index
	}
	if err := unix.Sendto(fd, frame, 0, &unix.SockaddrLinklayer{Ifindex: ifindex}); err != nil {
		t.Fatalf("send frame: %v", err)
	}
}

func (c *vethCapture) frame(fromPeer bool, etherType uint16, payload []byte) []byte {
	src, dst := c.host.HardwareAddr, c.peer.HardwareAddr
	if fromPeer {
		src, dst = dst, src
	}
	frame := make([]byte, 14, 14+len(payload))
	copy(frame[0:6], dst)
	copy(frame[6:12], src)
	binary.BigEndian.PutUint16(frame[12:14], etherType)
	return append(frame, payload...)
}

type capturedEvent struct {
	sessionID                   uuid.UUID
	generation, monoNs          uint64
	ifindex, original, captured uint32
	direction                   uint8
	data                        []byte
}

func parseEvent(record ringbuf.Record) (capturedEvent, error) {
	if len(record.RawSample) < 45 {
		return capturedEvent{}, fmt.Errorf("short event: %d", len(record.RawSample))
	}
	sample := record.RawSample
	captured := binary.NativeEndian.Uint32(sample[40:44])
	if uint64(len(sample)) < uint64(45)+uint64(captured) {
		return capturedEvent{}, fmt.Errorf("short packet data: sample=%d captured=%d", len(sample), captured)
	}
	var id uuid.UUID
	copy(id[:], sample[:16])
	return capturedEvent{
		sessionID:  id,
		generation: binary.NativeEndian.Uint64(sample[16:24]),
		monoNs:     binary.NativeEndian.Uint64(sample[24:32]),
		ifindex:    binary.NativeEndian.Uint32(sample[32:36]),
		original:   binary.NativeEndian.Uint32(sample[36:40]),
		captured:   captured,
		direction:  sample[44],
		data:       sample[45 : 45+captured],
	}, nil
}

func (c *vethCapture) nextEvent(t *testing.T) capturedEvent {
	t.Helper()
	select {
	case record := <-c.records:
		event, err := parseEvent(record)
		if err != nil {
			t.Fatal(err)
		}
		return event
	case err := <-c.readErrors:
		t.Fatalf("ring buffer read: %v", err)
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for packet event")
	}
	return capturedEvent{}
}

func (c *vethCapture) expectMarker(t *testing.T, marker string) capturedEvent {
	t.Helper()
	for {
		event := c.nextEvent(t)
		if bytes.Contains(event.data, []byte(marker)) {
			return event
		}
		t.Fatalf("received filtered packet before marker %q: %x", marker, event.data)
	}
}

func ipv4Packet(protocol uint8, source, destination string, srcPort, dstPort uint16, tag string) []byte {
	transport := transportHeader(protocol, srcPort, dstPort, tag)
	packet := make([]byte, 20, 20+len(transport))
	packet[0] = 0x45
	binary.BigEndian.PutUint16(packet[2:4], uint16(20+len(transport)))
	packet[8] = 64
	packet[9] = protocol
	src := netip.MustParseAddr(source).As4()
	dst := netip.MustParseAddr(destination).As4()
	copy(packet[12:16], src[:])
	copy(packet[16:20], dst[:])
	return append(packet, transport...)
}

func ipv6Packet(protocol uint8, source, destination string, srcPort, dstPort uint16, tag string) []byte {
	transport := transportHeader(protocol, srcPort, dstPort, tag)
	packet := make([]byte, 40, 40+len(transport))
	packet[0] = 0x60
	binary.BigEndian.PutUint16(packet[4:6], uint16(len(transport)))
	packet[6] = protocol
	packet[7] = 64
	src := netip.MustParseAddr(source).As16()
	dst := netip.MustParseAddr(destination).As16()
	copy(packet[8:24], src[:])
	copy(packet[24:40], dst[:])
	return append(packet, transport...)
}

func transportHeader(protocol uint8, srcPort, dstPort uint16, tag string) []byte {
	length := 8
	if protocol == unix.IPPROTO_TCP {
		length = 20
	}
	header := make([]byte, length, length+len(tag))
	binary.BigEndian.PutUint16(header[0:2], srcPort)
	binary.BigEndian.PutUint16(header[2:4], dstPort)
	if protocol == unix.IPPROTO_TCP {
		header[12] = 5 << 4
	} else if protocol == unix.IPPROTO_UDP {
		binary.BigEndian.PutUint16(header[4:6], uint16(length+len(tag)))
	}
	return append(header, tag...)
}

func testDirectionsAndNonIP(t *testing.T) {
	c := newVethCapture(t, true)
	req := integrationRequest()
	req.SnapLen = 64
	c.configure(t, req)

	payload := bytes.Repeat([]byte{0xa5}, 100)
	frame := c.frame(true, 0x0806, append([]byte("non-ip-ingress"), payload...))
	c.send(t, true, frame)
	event := c.expectMarker(t, "non-ip-ingress")
	if event.direction != 1 || event.ifindex != uint32(c.host.Index) || event.generation != req.Generation || event.sessionID != uuid.MustParse(testSessionID) {
		t.Fatalf("unexpected ingress metadata: %#v", event)
	}
	if event.original != uint32(len(frame)) || event.captured != 64 || len(event.data) != 64 || event.monoNs == 0 {
		t.Fatalf("unexpected ingress lengths: %#v", event)
	}

	egress := c.frame(false, 0x0806, []byte("non-ip-egress"))
	c.send(t, false, egress)
	event = c.expectMarker(t, "non-ip-egress")
	if event.direction != 2 || !bytes.Equal(event.data, egress) {
		t.Fatalf("unexpected egress event: %#v", event)
	}
}

func testKernelFilters(t *testing.T) {
	c := newVethCapture(t, true)
	tests := []struct {
		name    string
		filter  capture.Filter
		drop    [][]byte
		allowed []byte
		marker  string
	}{
		{
			name:   "IPv4 TCP protocol and destination port",
			filter: capture.Filter{Protocols: []string{"tcp"}, DestinationPorts: []capture.PortRange{{First: 443, Last: 443}}},
			drop: [][]byte{
				c.frame(true, 0x0800, ipv4Packet(unix.IPPROTO_UDP, "192.0.2.1", "192.0.2.2", 1234, 443, "drop-udp")),
				c.frame(true, 0x0800, ipv4Packet(unix.IPPROTO_TCP, "192.0.2.1", "192.0.2.2", 1234, 80, "drop-port")),
			},
			allowed: c.frame(true, 0x0800, ipv4Packet(unix.IPPROTO_TCP, "192.0.2.1", "192.0.2.2", 1234, 443, "allow-v4-tcp")),
			marker:  "allow-v4-tcp",
		},
		{
			name:    "IPv6 TCP",
			filter:  capture.Filter{Protocols: []string{"tcp"}, DestinationPorts: []capture.PortRange{{First: 443, Last: 443}}},
			drop:    [][]byte{c.frame(true, 0x86dd, ipv6Packet(unix.IPPROTO_TCP, "2001:db8::1", "2001:db8::2", 1234, 80, "drop-v6-port"))},
			allowed: c.frame(true, 0x86dd, ipv6Packet(unix.IPPROTO_TCP, "2001:db8::1", "2001:db8::2", 1234, 443, "allow-v6-tcp")),
			marker:  "allow-v6-tcp",
		},
		{
			name:   "IPv4 source CIDR mismatch and IPv6 family mismatch",
			filter: capture.Filter{SourceCIDRs: []string{"192.0.2.0/24"}},
			drop: [][]byte{
				c.frame(true, 0x0800, ipv4Packet(unix.IPPROTO_UDP, "198.51.100.1", "192.0.2.2", 1234, 53, "drop-v4-cidr")),
				c.frame(true, 0x86dd, ipv6Packet(unix.IPPROTO_UDP, "2001:db8::1", "2001:db8::2", 1234, 53, "drop-v6-family")),
			},
			allowed: c.frame(true, 0x0800, ipv4Packet(unix.IPPROTO_UDP, "192.0.2.99", "192.0.2.2", 1234, 53, "allow-v4-cidr")),
			marker:  "allow-v4-cidr",
		},
		{
			name:    "IPv6 destination CIDR mismatch",
			filter:  capture.Filter{DestinationCIDRs: []string{"2001:db8:1::/64"}},
			drop:    [][]byte{c.frame(true, 0x86dd, ipv6Packet(unix.IPPROTO_UDP, "2001:db8::1", "2001:db8:2::2", 1234, 53, "drop-v6-cidr"))},
			allowed: c.frame(true, 0x86dd, ipv6Packet(unix.IPPROTO_UDP, "2001:db8::1", "2001:db8:1::2", 1234, 53, "allow-v6-cidr")),
			marker:  "allow-v6-cidr",
		},
		{
			name:    "ICMP with a port filter",
			filter:  capture.Filter{Protocols: []string{"tcp", "icmp"}, SourcePorts: []capture.PortRange{{First: 1000, Last: 2000}}},
			drop:    [][]byte{c.frame(true, 0x0800, ipv4Packet(unix.IPPROTO_ICMP, "192.0.2.1", "192.0.2.2", 0, 0, "drop-icmp-port"))},
			allowed: c.frame(true, 0x0800, ipv4Packet(unix.IPPROTO_TCP, "192.0.2.1", "192.0.2.2", 1234, 443, "allow-tcp-port")),
			marker:  "allow-tcp-port",
		},
		{
			name:    "truncated TCP header",
			filter:  capture.Filter{Protocols: []string{"tcp"}},
			drop:    [][]byte{c.frame(true, 0x0800, ipv4Packet(unix.IPPROTO_TCP, "192.0.2.1", "192.0.2.2", 1234, 443, "drop-truncated")[:20])},
			allowed: c.frame(true, 0x0800, ipv4Packet(unix.IPPROTO_TCP, "192.0.2.1", "192.0.2.2", 1234, 443, "allow-complete")),
			marker:  "allow-complete",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			req := integrationRequest()
			req.Filter = tt.filter
			c.configure(t, req)
			for _, frame := range tt.drop {
				c.send(t, true, frame)
			}
			c.send(t, true, tt.allowed)
			c.expectMarker(t, tt.marker)
			cfg, err := configFromRequest(req)
			if err != nil {
				t.Fatal(err)
			}
			if err := c.objects.Sessions.Lookup(uint32(c.host.Index), &cfg); err != nil {
				t.Fatal(err)
			}
			if cfg.Accepted != 1 || cfg.RateDropped != 0 {
				t.Fatalf("unexpected filter counters: accepted=%d rate dropped=%d", cfg.Accepted, cfg.RateDropped)
			}
		})
	}
}

func testTokenRefill(t *testing.T) {
	c := newVethCapture(t, true)
	req := integrationRequest()
	req.MaxPacketsPerSecond = 1
	c.configure(t, req)
	c.send(t, true, c.frame(true, 0x0806, []byte("rate-first")))
	c.expectMarker(t, "rate-first")
	c.send(t, true, c.frame(true, 0x0806, []byte("rate-dropped")))
	time.Sleep(1100 * time.Millisecond)
	c.send(t, true, c.frame(true, 0x0806, []byte("rate-refilled")))
	c.expectMarker(t, "rate-refilled")
	cfg, err := configFromRequest(req)
	if err != nil {
		t.Fatal(err)
	}
	if err := c.objects.Sessions.Lookup(uint32(c.host.Index), &cfg); err != nil {
		t.Fatal(err)
	}
	if cfg.Accepted != 2 || cfg.RateDropped != 1 {
		t.Fatalf("rate counters = accepted %d, dropped %d; want 2 and 1", cfg.Accepted, cfg.RateDropped)
	}
}

func testFractionalTokenRefill(t *testing.T) {
	c := newVethCapture(t, true)
	req := integrationRequest()
	req.MaxPacketsPerSecond = 1
	c.configure(t, req)
	c.send(t, true, c.frame(true, 0x0806, []byte("fractional-first")))
	c.expectMarker(t, "fractional-first")
	time.Sleep(500 * time.Millisecond)
	c.send(t, true, c.frame(true, 0x0806, []byte("fractional-half")))
	time.Sleep(500 * time.Millisecond)
	c.send(t, true, c.frame(true, 0x0806, []byte("fractional-full")))
	c.expectMarker(t, "fractional-full")
	cfg, err := configFromRequest(req)
	if err != nil {
		t.Fatal(err)
	}
	if err := c.objects.Sessions.Lookup(uint32(c.host.Index), &cfg); err != nil {
		t.Fatal(err)
	}
	if cfg.Accepted != 2 || cfg.RateDropped != 1 || cfg.PacketRateDropped != 1 || cfg.ByteRateDropped != 0 {
		t.Fatalf("fractional counters accepted=%d rate=%d packet=%d byte=%d; want 2/1/1/0", cfg.Accepted, cfg.RateDropped, cfg.PacketRateDropped, cfg.ByteRateDropped)
	}
}

func testRingBufferDrops(t *testing.T) {
	c := newVethCapture(t, false)
	req := integrationRequest()
	req.SnapLen = 2048
	req.MaxBytesPerSecond = 4_000_000_000
	c.configure(t, req)
	frame := c.frame(false, 0x0806, make([]byte, 2048-14))
	const packets = 10000
	for i := 0; i < packets; i++ {
		c.send(t, false, frame)
	}
	cfg, err := configFromRequest(req)
	if err != nil {
		t.Fatal(err)
	}
	if err := c.objects.Sessions.Lookup(uint32(c.host.Index), &cfg); err != nil {
		t.Fatal(err)
	}
	if cfg.Accepted != packets || cfg.RingbufDropped == 0 {
		t.Fatalf("ring buffer counters = accepted %d, dropped %d; want %d and nonzero", cfg.Accepted, cfg.RingbufDropped, packets)
	}
}

func requireManagerIntegration(t *testing.T) {
	t.Helper()
	if os.Getenv("KUBECAP_EBPF_TEST") != "1" {
		t.Skip("set KUBECAP_EBPF_TEST=1 on a privileged Linux host to run eBPF integration tests")
	}
	if err := rlimit.RemoveMemlock(); err != nil {
		t.Fatalf("remove memlock limit: %v", err)
	}
}

type managerVeth struct {
	host, peer     *net.Interface
	hostFD, peerFD int
	hostName       string
}

func newManagerVeth(t *testing.T) *managerVeth {
	t.Helper()
	suffix := os.Getpid()
	hostName := fmt.Sprintf("kcmh%d", suffix)
	peerName := fmt.Sprintf("kcmp%d", suffix)
	runIP(t, "link", "add", hostName, "type", "veth", "peer", "name", peerName)
	veth := &managerVeth{hostFD: -1, peerFD: -1, hostName: hostName}
	t.Cleanup(func() {
		if veth.hostFD >= 0 {
			_ = unix.Close(veth.hostFD)
		}
		if veth.peerFD >= 0 {
			_ = unix.Close(veth.peerFD)
		}
		_ = exec.Command("ip", "link", "del", hostName).Run()
	})
	for _, name := range []string{hostName, peerName} {
		path := fmt.Sprintf("/proc/sys/net/ipv6/conf/%s/disable_ipv6", name)
		if err := os.WriteFile(path, []byte("1\n"), 0o644); err != nil {
			t.Fatalf("disable IPv6 on %s: %v", name, err)
		}
		runIP(t, "link", "set", "dev", name, "up")
	}
	var err error
	veth.host, err = net.InterfaceByName(hostName)
	if err != nil {
		t.Fatal(err)
	}
	veth.peer, err = net.InterfaceByName(peerName)
	if err != nil {
		t.Fatal(err)
	}
	veth.hostFD = packetSocket(t, veth.host.Index)
	veth.peerFD = packetSocket(t, veth.peer.Index)
	return veth
}

func (v *managerVeth) send(t *testing.T, fromPeer bool, marker string) []byte {
	t.Helper()
	src, dst := v.host.HardwareAddr, v.peer.HardwareAddr
	fd, ifindex := v.hostFD, v.host.Index
	if fromPeer {
		src, dst, fd, ifindex = dst, src, v.peerFD, v.peer.Index
	}
	frame := make([]byte, 14, 14+len(marker))
	copy(frame[0:6], dst)
	copy(frame[6:12], src)
	binary.BigEndian.PutUint16(frame[12:14], 0x0806)
	frame = append(frame, marker...)
	if err := unix.Sendto(fd, frame, 0, &unix.SockaddrLinklayer{Ifindex: ifindex}); err != nil {
		t.Fatalf("send %s: %v", marker, err)
	}
	return frame
}

func nextManagerPacket(t *testing.T, out chan capture.Event, marker string) capture.Packet {
	t.Helper()
	deadline := time.After(3 * time.Second)
	for {
		select {
		case event := <-out:
			if event.Packet == nil {
				continue
			}
			if !bytes.Contains(event.Packet.Data, []byte(marker)) {
				t.Fatalf("received packet before marker %q: %x", marker, event.Packet.Data)
			}
			return *event.Packet
		case <-deadline:
			t.Fatalf("timed out waiting for %q", marker)
		}
	}
}

func managerFilterCount(t *testing.T, ifindex int, name string) int {
	t.Helper()
	link, err := netlink.LinkByIndex(ifindex)
	if err != nil {
		t.Fatal(err)
	}
	count := 0
	for _, parent := range []uint32{netlink.HANDLE_MIN_INGRESS, netlink.HANDLE_MIN_EGRESS} {
		filters, err := netlink.FilterList(link, parent)
		if err != nil {
			t.Fatal(err)
		}
		for _, filter := range filters {
			if bpfFilter, ok := filter.(*netlink.BpfFilter); ok && bpfFilter.Name == name {
				count++
			}
		}
	}
	return count
}

func TestManagerCapture(t *testing.T) {
	requireManagerIntegration(t)
	veth := newManagerVeth(t)
	manager, err := NewManager()
	if err != nil {
		t.Fatalf("NewManager: %v", err)
	}
	t.Cleanup(func() {
		if err := manager.Close(); err != nil {
			t.Errorf("close manager: %v", err)
		}
	})

	req := integrationRequest()
	req.SnapLen = 64
	ctx, cancel := context.WithCancel(context.Background())
	out := make(chan capture.Event, 16)
	done := make(chan error, 1)
	go func() { done <- manager.RunCapture(ctx, req, veth.host.Index, out) }()
	select {
	case event := <-out:
		if event.Info == nil || event.Info.Mode != capture.ModeEBPF || event.Info.HostInterface != veth.host.Name || event.Info.LinkType != 1 {
			t.Fatalf("Info = %#v", event)
		}
	case err := <-done:
		t.Fatalf("RunCapture returned before Info: %v", err)
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for manager Info")
	}
	if got := managerFilterCount(t, veth.host.Index, kubeCAPFilterName); got != 2 {
		t.Fatalf("attached KubeCAP filters = %d; want 2", got)
	}

	ingressFrame := veth.send(t, true, "manager-ingress")
	ingress := nextManagerPacket(t, out, "manager-ingress")
	if ingress.SessionID != req.SessionID || ingress.Generation != req.Generation || ingress.Sequence != 1 || ingress.Direction != capture.DirectionIngress || ingress.OriginalLength != uint32(len(ingressFrame)) || !bytes.Equal(ingress.Data, ingressFrame) || ingress.Timestamp.IsZero() {
		t.Fatalf("ingress packet = %#v", ingress)
	}
	egressFrame := veth.send(t, false, "manager-egress")
	egress := nextManagerPacket(t, out, "manager-egress")
	if egress.Sequence != 2 || egress.Direction != capture.DirectionEgress || !bytes.Equal(egress.Data, egressFrame) {
		t.Fatalf("egress packet = %#v", egress)
	}

	cancel()
	select {
	case err := <-done:
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("RunCapture cancellation error = %v", err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("RunCapture did not stop after cancellation")
	}
	if got := managerFilterCount(t, veth.host.Index, kubeCAPFilterName); got != 0 {
		t.Fatalf("KubeCAP filters after detach = %d; want 0", got)
	}
	var cfg bpfSessionConfig
	if err := manager.objects.Sessions.Lookup(uint32(veth.host.Index), &cfg); !errors.Is(err, ebpf.ErrKeyNotExist) {
		t.Fatalf("session map lookup after detach = %v; want ErrKeyNotExist", err)
	}
}

func TestStaleFilterCleanup(t *testing.T) {
	requireManagerIntegration(t)
	veth := newManagerVeth(t)
	var stale bpfObjects
	if err := loadBpfObjects(&stale, nil); err != nil {
		t.Fatalf("load stale objects: %v", err)
	}
	defer stale.Close()
	qdisc := &netlink.Clsact{QdiscAttrs: netlink.QdiscAttrs{LinkIndex: veth.host.Index, Handle: netlink.MakeHandle(0xffff, 0), Parent: netlink.HANDLE_CLSACT}}
	if err := netlink.QdiscAdd(qdisc); err != nil {
		t.Fatal(err)
	}
	for _, parent := range []uint32{netlink.HANDLE_MIN_INGRESS, netlink.HANDLE_MIN_EGRESS} {
		staleFilter := newKubeCAPFilter(veth.host.Index, parent, 8, stale.CaptureIngress.FD())
		if err := netlink.FilterAdd(staleFilter); err != nil {
			t.Fatalf("add stale filter: %v", err)
		}
	}
	foreign := &netlink.BpfFilter{
		FilterAttrs: netlink.FilterAttrs{LinkIndex: veth.host.Index, Parent: netlink.HANDLE_MIN_INGRESS, Handle: netlink.MakeHandle(0, 1), Protocol: unix.ETH_P_ALL, Priority: 1},
		Fd:          stale.CaptureIngress.FD(), Name: "kubecap-foreign", DirectAction: true,
	}
	if err := netlink.FilterAdd(foreign); err != nil {
		t.Fatalf("add foreign filter: %v", err)
	}

	manager, err := NewManager()
	if err != nil {
		t.Fatalf("NewManager with stale filters: %v", err)
	}
	if got := managerFilterCount(t, veth.host.Index, kubeCAPFilterName); got != 0 {
		t.Fatalf("stale KubeCAP filters after startup = %d; want 0", got)
	}
	if got := managerFilterCount(t, veth.host.Index, "kubecap-foreign"); got != 1 {
		t.Fatalf("foreign filters after startup = %d; want 1", got)
	}
	if err := manager.Close(); err != nil {
		t.Fatalf("close manager: %v", err)
	}
	if got := managerFilterCount(t, veth.host.Index, "kubecap-foreign"); got != 1 {
		t.Fatalf("foreign filters after manager close = %d; want 1", got)
	}
}
