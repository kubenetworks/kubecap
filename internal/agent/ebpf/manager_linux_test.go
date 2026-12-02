//go:build linux

package ebpf

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"reflect"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	ciliumbpf "github.com/cilium/ebpf"
	"github.com/cilium/ebpf/ringbuf"
	"github.com/google/uuid"
	"github.com/kubenetworks/kubecap/internal/agent/target"
	"github.com/kubenetworks/kubecap/internal/capture"
	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"
)

const (
	managerSessionA = "0f0d5f4a-4912-4f2f-a406-d4e3a5f52001"
	managerSessionB = "0f0d5f4a-4912-4f2f-a406-d4e3a5f52002"
)

type fakeReadResult struct {
	record ringbuf.Record
	err    error
}

type fakeRingReader struct {
	results chan fakeReadResult
	done    chan struct{}
	once    sync.Once
}

func newFakeRingReader() *fakeRingReader {
	return &fakeRingReader{results: make(chan fakeReadResult, 16), done: make(chan struct{})}
}

func (r *fakeRingReader) Read() (ringbuf.Record, error) {
	select {
	case result := <-r.results:
		return result.record, result.err
	case <-r.done:
		return ringbuf.Record{}, ringbuf.ErrClosed
	}
}

func (r *fakeRingReader) Close() error {
	r.once.Do(func() { close(r.done) })
	return nil
}

type fakeSessionMap struct {
	mu         sync.Mutex
	values     map[uint32]bpfSessionConfig
	deletes    []uint32
	updates    int
	deleteHook func(interface{}) error
}

func newFakeSessionMap() *fakeSessionMap {
	return &fakeSessionMap{values: make(map[uint32]bpfSessionConfig)}
}

func (m *fakeSessionMap) Update(key, value interface{}, _ ciliumbpf.MapUpdateFlags) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.updates++
	m.values[key.(uint32)] = value.(bpfSessionConfig)
	return nil
}

func (m *fakeSessionMap) Delete(key interface{}) error {
	m.mu.Lock()
	hook := m.deleteHook
	m.mu.Unlock()
	if hook != nil {
		if err := hook(key); err != nil {
			return err
		}
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	index := key.(uint32)
	delete(m.values, index)
	m.deletes = append(m.deletes, index)
	return nil
}

func (m *fakeSessionMap) setDeleteHook(hook func(interface{}) error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.deleteHook = hook
}

func (m *fakeSessionMap) Lookup(key, value interface{}) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	cfg, ok := m.values[key.(uint32)]
	if !ok {
		return ciliumbpf.ErrKeyNotExist
	}
	*(value.(*bpfSessionConfig)) = cfg
	return nil
}

type fakeFilterKey struct {
	link               int
	parent             uint32
	priority, protocol uint16
}

type fakeTC struct {
	mu             sync.Mutex
	links          []netlink.Link
	filters        map[fakeFilterKey]netlink.Filter
	qdiscs         map[int]bool
	addErr         error
	addCalls       int
	addHook        func(netlink.Filter) error
	delHook        func(netlink.Filter) error
	maxKubeFilters int
}

func newFakeTC() *fakeTC {
	return &fakeTC{filters: make(map[fakeFilterKey]netlink.Filter), qdiscs: make(map[int]bool)}
}

func fakeFilterKeyOf(filter netlink.Filter) fakeFilterKey {
	attrs := filter.Attrs()
	return fakeFilterKey{link: attrs.LinkIndex, parent: attrs.Parent, priority: attrs.Priority, protocol: attrs.Protocol}
}

func (f *fakeTC) LinkList() ([]netlink.Link, error) {
	return append([]netlink.Link(nil), f.links...), nil
}

func (f *fakeTC) QdiscAdd(qdisc netlink.Qdisc) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	index := qdisc.Attrs().LinkIndex
	if f.qdiscs[index] {
		return unix.EEXIST
	}
	f.qdiscs[index] = true
	return nil
}

func (f *fakeTC) FilterAdd(filter netlink.Filter) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.addCalls++
	if f.addErr != nil {
		return f.addErr
	}
	if f.addHook != nil {
		if err := f.addHook(filter); err != nil {
			return err
		}
	}
	key := fakeFilterKeyOf(filter)
	if _, exists := f.filters[key]; exists {
		return unix.EEXIST
	}
	copyOfFilter := *filter.(*netlink.BpfFilter)
	f.filters[key] = &copyOfFilter
	count := 0
	for _, candidate := range f.filters {
		if candidate.(*netlink.BpfFilter).Name == kubeCAPFilterName {
			count++
		}
	}
	if count > f.maxKubeFilters {
		f.maxKubeFilters = count
	}
	return nil
}

func (f *fakeTC) FilterDel(filter netlink.Filter) error {
	f.mu.Lock()
	key := fakeFilterKeyOf(filter)
	_, exists := f.filters[key]
	hook := f.delHook
	f.mu.Unlock()
	if !exists {
		return unix.ENOENT
	}
	if hook != nil {
		if err := hook(filter); err != nil {
			return err
		}
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	delete(f.filters, key)
	return nil
}

func (f *fakeTC) setAddHook(hook func(netlink.Filter) error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.addHook = hook
}

func (f *fakeTC) setDeleteHook(hook func(netlink.Filter) error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.delHook = hook
}

func (f *fakeTC) addCallCount() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.addCalls
}

func (f *fakeTC) FilterList(link netlink.Link, parent uint32) ([]netlink.Filter, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	var result []netlink.Filter
	for key, filter := range f.filters {
		if key.link == link.Attrs().Index && key.parent == parent {
			result = append(result, filter)
		}
	}
	return result, nil
}

func (f *fakeTC) countNamed(name string) int {
	f.mu.Lock()
	defer f.mu.Unlock()
	count := 0
	for _, filter := range f.filters {
		if bpfFilter, ok := filter.(*netlink.BpfFilter); ok && bpfFilter.Name == name {
			count++
		}
	}
	return count
}

func newFakeManager(t *testing.T) (*Manager, *fakeRingReader, *fakeSessionMap, *fakeTC) {
	t.Helper()
	reader := newFakeRingReader()
	sessions := newFakeSessionMap()
	tc := newFakeTC()
	manager, err := newManagerWithDependencies(reader, sessions, tc, NewClockConverter(1000, time.Unix(10, 500)))
	if err != nil {
		t.Fatal(err)
	}
	manager.interfaceByIndex = func(index int) (*net.Interface, error) {
		return &net.Interface{Index: index, Name: fmt.Sprintf("veth%d", index)}, nil
	}
	t.Cleanup(func() { _ = manager.Close() })
	return manager, reader, sessions, tc
}

func managerRequest(session string, generation uint64) capture.Request {
	return capture.Request{
		SessionID: session, Generation: generation, ContainerID: "containerd://container",
		SnapLen: 128, MaxPacketsPerSecond: 1000, MaxBytesPerSecond: 1_000_000,
	}
}

func beginFakeCapture(manager *Manager, req capture.Request, hostIfIndex int) (context.CancelFunc, chan capture.Event, chan error) {
	ctx, cancel := context.WithCancel(context.Background())
	out := make(chan capture.Event, 8)
	done := make(chan error, 1)
	go func() { done <- manager.RunCapture(ctx, req, hostIfIndex, out) }()
	return cancel, out, done
}

func startFakeCapture(t *testing.T, manager *Manager, req capture.Request, hostIfIndex int) (context.CancelFunc, chan capture.Event, chan error) {
	t.Helper()
	cancel, out, done := beginFakeCapture(manager, req, hostIfIndex)
	select {
	case event := <-out:
		if event.Info == nil || event.Info.Mode != capture.ModeEBPF || event.Info.LinkType != 1 || event.Info.HostInterface != fmt.Sprintf("veth%d", hostIfIndex) {
			cancel()
			t.Fatalf("first event = %#v; want eBPF Ethernet Info", event)
		}
	case err := <-done:
		cancel()
		t.Fatalf("RunCapture returned before Info: %v", err)
	case <-time.After(3 * time.Second):
		cancel()
		t.Fatal("timed out waiting for Info")
	}
	return cancel, out, done
}

func managerRawRecord(session string, generation, mono uint64, direction byte, original uint32, data []byte) []byte {
	sample := make([]byte, 2096)
	for i := 45; i < len(sample); i++ {
		sample[i] = 0xee
	}
	id := uuid.MustParse(session)
	copy(sample[:16], id[:])
	binary.NativeEndian.PutUint64(sample[16:24], generation)
	binary.NativeEndian.PutUint64(sample[24:32], mono)
	binary.NativeEndian.PutUint32(sample[32:36], 11)
	binary.NativeEndian.PutUint32(sample[36:40], original)
	binary.NativeEndian.PutUint32(sample[40:44], uint32(len(data)))
	sample[44] = direction
	copy(sample[45:], data)
	return sample
}

func receivePacket(t *testing.T, out chan capture.Event) capture.Packet {
	t.Helper()
	select {
	case event := <-out:
		if event.Packet == nil {
			t.Fatalf("event = %#v; want packet", event)
		}
		return *event.Packet
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for packet")
	}
	return capture.Packet{}
}

func waitCaptureError(t *testing.T, done chan error) error {
	t.Helper()
	select {
	case err := <-done:
		return err
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for RunCapture")
		return nil
	}
}

func fakeCounts(sessions *fakeSessionMap, tc *fakeTC) (int, int) {
	sessions.mu.Lock()
	updates := sessions.updates
	sessions.mu.Unlock()
	return updates, tc.addCallCount()
}

func TestFakeRingDispatchesOnlyToMatchingSession(t *testing.T) {
	manager, reader, _, _ := newFakeManager(t)
	cancelA, outA, _ := startFakeCapture(t, manager, managerRequest(managerSessionA, 2), 11)
	defer cancelA()
	cancelB, outB, _ := startFakeCapture(t, manager, managerRequest(managerSessionB, 7), 12)
	defer cancelB()

	reader.results <- fakeReadResult{record: ringbuf.Record{RawSample: managerRawRecord(managerSessionA, 2, 1500, 1, 90, []byte{1, 2, 3})}}
	packet := receivePacket(t, outA)
	if packet.SessionID != managerSessionA || packet.Generation != 2 || packet.Sequence != 1 ||
		packet.Timestamp.UnixNano() != time.Unix(10, 1000).UnixNano() || packet.LinkType != 1 ||
		packet.Direction != capture.DirectionIngress || packet.OriginalLength != 90 || !reflect.DeepEqual(packet.Data, []byte{1, 2, 3}) {
		t.Fatalf("packet = %#v; want exact fixed-capacity record contents", packet)
	}
	if len(outB) != 0 {
		t.Fatalf("session B received %d events for session A record", len(outB))
	}

	reader.results <- fakeReadResult{record: ringbuf.Record{RawSample: managerRawRecord(managerSessionB, 7, 900, 2, 4, []byte{4, 5, 6, 7})}}
	packet = receivePacket(t, outB)
	if packet.SessionID != managerSessionB || packet.Direction != capture.DirectionEgress || packet.Timestamp.UnixNano() != time.Unix(10, 400).UnixNano() || len(packet.Data) != 4 {
		t.Fatalf("session B packet = %#v", packet)
	}
	if len(outA) != 0 {
		t.Fatalf("session A received %d events for session B record", len(outA))
	}
}

func TestGenerationReplacementDetachesBeforeNewAttach(t *testing.T) {
	manager, reader, _, tc := newFakeManager(t)
	cancelOld, outOld, oldDone := startFakeCapture(t, manager, managerRequest(managerSessionA, 2), 11)
	defer cancelOld()
	cancelNew, outNew, newDone := startFakeCapture(t, manager, managerRequest(managerSessionA, 3), 11)
	defer cancelNew()

	select {
	case err := <-oldDone:
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("old RunCapture error = %v; want context.Canceled", err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("old generation was not canceled")
	}
	if tc.maxKubeFilters != 2 {
		t.Fatalf("maximum simultaneous KubeCAP filters = %d; want ingress and egress only", tc.maxKubeFilters)
	}
	reader.results <- fakeReadResult{record: ringbuf.Record{RawSample: managerRawRecord(managerSessionA, 2, 1100, 1, 1, []byte{9})}}
	reader.results <- fakeReadResult{record: ringbuf.Record{RawSample: managerRawRecord(managerSessionA, 3, 1200, 1, 1, []byte{8})}}
	packet := receivePacket(t, outNew)
	if packet.Generation != 3 || !reflect.DeepEqual(packet.Data, []byte{8}) {
		t.Fatalf("new generation packet = %#v; stale generation was not discarded", packet)
	}
	for len(outOld) > 0 {
		if event := <-outOld; event.Packet != nil {
			t.Fatalf("old generation received packet %#v after replacement", event.Packet)
		}
	}

	cancelNew()
	select {
	case err := <-newDone:
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("new RunCapture error = %v; want context.Canceled", err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("new generation did not stop")
	}
	if got := tc.countNamed(kubeCAPFilterName); got != 0 {
		t.Fatalf("KubeCAP filters after cancellation = %d; want 0", got)
	}
}

func TestThreeGenerationReplacementWaitsForOriginalCleanup(t *testing.T) {
	manager, _, sessions, tc := newFakeManager(t)
	_, _, firstDone := startFakeCapture(t, manager, managerRequest(managerSessionA, 1), 11)

	deleteStarted := make(chan struct{})
	releaseDelete := make(chan struct{})
	var releaseOnce sync.Once
	release := func() { releaseOnce.Do(func() { close(releaseDelete) }) }
	defer release()
	tc.setDeleteHook(func(filter netlink.Filter) error {
		if filter.Attrs().Parent != netlink.HANDLE_MIN_INGRESS {
			return nil
		}
		select {
		case <-deleteStarted:
		default:
			close(deleteStarted)
		}
		<-releaseDelete
		return nil
	})

	cancelSecond, _, secondDone := beginFakeCapture(manager, managerRequest(managerSessionA, 2), 11)
	defer cancelSecond()
	select {
	case <-deleteStarted:
	case <-time.After(3 * time.Second):
		t.Fatal("first generation did not begin blocked detach")
	}
	cancelThird, thirdOut, thirdDone := beginFakeCapture(manager, managerRequest(managerSessionA, 3), 11)
	defer cancelThird()

	select {
	case err := <-secondDone:
		t.Fatalf("intermediate generation finished before original cleanup: %v", err)
	case <-time.After(75 * time.Millisecond):
	}
	if updates, adds := fakeCounts(sessions, tc); updates != 1 || adds != 2 {
		t.Fatalf("third generation performed setup during original cleanup: updates=%d adds=%d", updates, adds)
	}
	if len(thirdOut) != 0 {
		t.Fatal("third generation emitted Info during original cleanup")
	}

	release()
	if err := waitCaptureError(t, firstDone); !errors.Is(err, context.Canceled) {
		t.Fatalf("first generation error = %v; want context.Canceled", err)
	}
	if err := waitCaptureError(t, secondDone); !errors.Is(err, context.Canceled) {
		t.Fatalf("canceled intermediate generation error = %v; want context.Canceled", err)
	}
	select {
	case event := <-thirdOut:
		if event.Info == nil {
			t.Fatalf("third generation event = %#v; want Info", event)
		}
	case err := <-thirdDone:
		t.Fatalf("third generation returned after successful predecessor cleanup: %v", err)
	case <-time.After(3 * time.Second):
		t.Fatal("third generation did not attach after original cleanup")
	}
	if updates, adds := fakeCounts(sessions, tc); updates != 2 || adds != 4 {
		t.Fatalf("third generation setup counts = updates %d adds %d; want 2 and 4", updates, adds)
	}
	if tc.maxKubeFilters != 2 {
		t.Fatalf("maximum simultaneous KubeCAP filters = %d; want 2", tc.maxKubeFilters)
	}
	cancelThird()
	if err := waitCaptureError(t, thirdDone); !errors.Is(err, context.Canceled) {
		t.Fatalf("third generation cancellation = %v; want context.Canceled", err)
	}
}

func TestReplacementAbortsWhenPredecessorDetachFails(t *testing.T) {
	for _, parent := range []uint32{netlink.HANDLE_MIN_INGRESS, netlink.HANDLE_MIN_EGRESS} {
		name := "ingress"
		if parent == netlink.HANDLE_MIN_EGRESS {
			name = "egress"
		}
		t.Run(name, func(t *testing.T) {
			manager, _, sessions, tc := newFakeManager(t)
			_, _, firstDone := startFakeCapture(t, manager, managerRequest(managerSessionA, 1), 11)
			detachErr := errors.New("detach " + name + " failed")
			tc.setDeleteHook(func(filter netlink.Filter) error {
				if filter.Attrs().Parent == parent {
					return detachErr
				}
				return nil
			})

			cancelSecond, secondOut, secondDone := beginFakeCapture(manager, managerRequest(managerSessionA, 2), 11)
			defer cancelSecond()
			err := waitCaptureError(t, secondDone)
			var capability *capture.CapabilityError
			if !errors.Is(err, detachErr) || errors.As(err, &capability) {
				t.Fatalf("replacement error = %v; want plain predecessor detach error", err)
			}
			if len(secondOut) != 0 {
				t.Fatalf("replacement emitted %d events after predecessor detach failure", len(secondOut))
			}
			if updates, adds := fakeCounts(sessions, tc); updates != 1 || adds != 2 {
				t.Fatalf("replacement setup after detach failure: updates=%d adds=%d; want 1 and 2", updates, adds)
			}
			if err := waitCaptureError(t, firstDone); !errors.Is(err, detachErr) {
				t.Fatalf("predecessor error = %v; want detach failure", err)
			}
		})
	}
}

func TestDetachFailureTerminatesManagerForRetriesAndOtherSessions(t *testing.T) {
	tests := []struct {
		name     string
		retryReq capture.Request
	}{
		{name: "same session retry", retryReq: managerRequest(managerSessionA, 2)},
		{name: "different session on same interface", retryReq: managerRequest(managerSessionB, 1)},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			manager, _, sessions, tc := newFakeManager(t)
			cancelFirst, _, firstDone := startFakeCapture(t, manager, managerRequest(managerSessionA, 1), 11)
			detachErr := errors.New("owned filter detach failed")
			tc.setDeleteHook(func(filter netlink.Filter) error {
				if filter.Attrs().Parent == netlink.HANDLE_MIN_INGRESS {
					return detachErr
				}
				return nil
			})
			cancelFirst()
			if err := waitCaptureError(t, firstDone); !errors.Is(err, detachErr) {
				t.Fatalf("first capture error = %v; want detach failure", err)
			}
			tc.setDeleteHook(nil)
			assertTerminalFailureRejectsCaptureOn(t, manager, sessions, tc, tt.retryReq, 11, detachErr)
		})
	}
}

func TestDetachFailureRejectsCaptureBeforeRemainingCleanupCompletes(t *testing.T) {
	manager, _, sessions, tc := newFakeManager(t)
	cancelFirst, _, firstDone := startFakeCapture(t, manager, managerRequest(managerSessionA, 1), 11)
	detachErr := errors.New("owned filter detach failed")
	tc.setDeleteHook(func(filter netlink.Filter) error {
		if filter.Attrs().Parent == netlink.HANDLE_MIN_INGRESS {
			return detachErr
		}
		return nil
	})

	mapDeleteStarted := make(chan struct{})
	releaseMapDelete := make(chan struct{})
	var releaseOnce sync.Once
	release := func() { releaseOnce.Do(func() { close(releaseMapDelete) }) }
	defer release()
	sessions.setDeleteHook(func(interface{}) error {
		select {
		case <-mapDeleteStarted:
		default:
			close(mapDeleteStarted)
		}
		<-releaseMapDelete
		return nil
	})
	cancelFirst()
	select {
	case <-mapDeleteStarted:
	case <-time.After(3 * time.Second):
		t.Fatal("capture did not reach blocked map cleanup")
	}

	cancelSecond, secondOut, secondDone := beginFakeCapture(manager, managerRequest(managerSessionB, 1), 11)
	defer cancelSecond()
	select {
	case err := <-secondDone:
		var capability *capture.CapabilityError
		if !errors.Is(err, detachErr) || errors.As(err, &capability) {
			t.Fatalf("capture during remaining cleanup = %v; want plain terminal detach error", err)
		}
	case event := <-secondOut:
		t.Fatalf("different session attached during remaining cleanup: %#v", event)
	case <-time.After(3 * time.Second):
		t.Fatal("capture during remaining cleanup did not reject terminal detach failure")
	}
	if updates, adds := fakeCounts(sessions, tc); updates != 1 || adds != 2 {
		t.Fatalf("capture during remaining cleanup performed setup: updates=%d adds=%d", updates, adds)
	}
	release()
	if err := waitCaptureError(t, firstDone); !errors.Is(err, detachErr) {
		t.Fatalf("first capture error = %v; want detach failure", err)
	}
}

func TestCloseAfterCompletedDetachFailureReturnsStickyError(t *testing.T) {
	manager, _, _, tc := newFakeManager(t)
	cancel, _, done := startFakeCapture(t, manager, managerRequest(managerSessionA, 1), 11)
	detachErr := errors.New("post-completion detach failed")
	tc.setDeleteHook(func(filter netlink.Filter) error {
		if filter.Attrs().Parent == netlink.HANDLE_MIN_INGRESS {
			return detachErr
		}
		return nil
	})
	cancel()
	if err := waitCaptureError(t, done); !errors.Is(err, detachErr) {
		t.Fatalf("RunCapture error = %v; want detach failure", err)
	}
	if err := manager.Close(); !errors.Is(err, detachErr) {
		t.Fatalf("Close after completed capture error = %v; want sticky detach failure", err)
	}
	if err := manager.Close(); !errors.Is(err, detachErr) {
		t.Fatalf("second Close error = %v; want retained detach failure", err)
	}
}

func TestCloseAfterCompletedPartialAttachRollbackReturnsStickyError(t *testing.T) {
	manager, _, _, tc := newFakeManager(t)
	attachErr := errors.New("post-completion egress add failed")
	rollbackErr := errors.New("post-completion ingress rollback failed")
	tc.setAddHook(func(filter netlink.Filter) error {
		if filter.Attrs().Parent == netlink.HANDLE_MIN_EGRESS {
			return attachErr
		}
		return nil
	})
	tc.setDeleteHook(func(filter netlink.Filter) error {
		if filter.Attrs().Parent == netlink.HANDLE_MIN_INGRESS {
			return rollbackErr
		}
		return nil
	})
	out := make(chan capture.Event, 1)
	err := manager.RunCapture(context.Background(), managerRequest(managerSessionA, 1), 11, out)
	if !errors.Is(err, attachErr) || !errors.Is(err, rollbackErr) {
		t.Fatalf("RunCapture error = %v; want attach and rollback failures", err)
	}
	if len(out) != 0 {
		t.Fatalf("partial attach emitted %d events", len(out))
	}
	if err := manager.Close(); !errors.Is(err, rollbackErr) {
		t.Fatalf("Close after completed partial attach error = %v; want sticky rollback failure", err)
	}
	if err := manager.Close(); !errors.Is(err, rollbackErr) {
		t.Fatalf("second Close error = %v; want retained rollback failure", err)
	}
}

func TestPartialAttachRollbackFailureRejectsQueuedSuccessor(t *testing.T) {
	manager, _, sessions, tc := newFakeManager(t)
	attachErr := errors.New("egress add failed")
	rollbackErr := errors.New("ingress rollback failed")
	var failEgress atomic.Bool
	tc.setAddHook(func(filter netlink.Filter) error {
		if filter.Attrs().Parent == netlink.HANDLE_MIN_EGRESS && failEgress.CompareAndSwap(false, true) {
			return attachErr
		}
		return nil
	})

	rollbackStarted := make(chan struct{})
	releaseRollback := make(chan struct{})
	var releaseOnce sync.Once
	release := func() { releaseOnce.Do(func() { close(releaseRollback) }) }
	defer release()
	tc.setDeleteHook(func(filter netlink.Filter) error {
		if filter.Attrs().Parent != netlink.HANDLE_MIN_INGRESS {
			return nil
		}
		select {
		case <-rollbackStarted:
		default:
			close(rollbackStarted)
		}
		<-releaseRollback
		return rollbackErr
	})

	_, firstOut, firstDone := beginFakeCapture(manager, managerRequest(managerSessionA, 1), 11)
	select {
	case <-rollbackStarted:
	case <-time.After(3 * time.Second):
		t.Fatal("partial attach did not begin ingress rollback")
	}
	cancelSecond, secondOut, secondDone := beginFakeCapture(manager, managerRequest(managerSessionA, 2), 11)
	defer cancelSecond()
	if len(firstOut) != 0 || len(secondOut) != 0 {
		t.Fatal("partial attach or queued successor emitted Info before cleanup")
	}
	if updates, adds := fakeCounts(sessions, tc); updates != 1 || adds != 2 {
		t.Fatalf("queued successor setup during blocked rollback: updates=%d adds=%d", updates, adds)
	}

	release()
	if err := waitCaptureError(t, firstDone); !errors.Is(err, rollbackErr) {
		t.Fatalf("partial attach error = %v; want rollback failure", err)
	}
	select {
	case err := <-secondDone:
		var capability *capture.CapabilityError
		if !errors.Is(err, rollbackErr) || errors.As(err, &capability) {
			t.Fatalf("queued successor error = %v; want plain inherited rollback failure", err)
		}
	case event := <-secondOut:
		t.Fatalf("queued successor emitted event after rollback failure: %#v", event)
	case <-time.After(3 * time.Second):
		t.Fatal("queued successor did not reject inherited rollback failure")
	}
	if len(secondOut) != 0 {
		t.Fatalf("queued successor emitted %d events", len(secondOut))
	}
	if updates, adds := fakeCounts(sessions, tc); updates != 1 || adds != 2 {
		t.Fatalf("queued successor performed setup after rollback failure: updates=%d adds=%d", updates, adds)
	}
}

func TestPartialAttachRollbackFailureReachesConcurrentClose(t *testing.T) {
	manager, _, _, tc := newFakeManager(t)
	attachErr := errors.New("egress add failed")
	rollbackErr := errors.New("ingress rollback failed")
	tc.setAddHook(func(filter netlink.Filter) error {
		if filter.Attrs().Parent == netlink.HANDLE_MIN_EGRESS {
			return attachErr
		}
		return nil
	})

	rollbackStarted := make(chan struct{})
	releaseRollback := make(chan struct{})
	var releaseOnce sync.Once
	release := func() { releaseOnce.Do(func() { close(releaseRollback) }) }
	defer release()
	tc.setDeleteHook(func(filter netlink.Filter) error {
		if filter.Attrs().Parent != netlink.HANDLE_MIN_INGRESS {
			return nil
		}
		select {
		case <-rollbackStarted:
		default:
			close(rollbackStarted)
		}
		<-releaseRollback
		return rollbackErr
	})

	_, out, done := beginFakeCapture(manager, managerRequest(managerSessionA, 1), 11)
	select {
	case <-rollbackStarted:
	case <-time.After(3 * time.Second):
		t.Fatal("partial attach did not begin ingress rollback")
	}
	closeDone := make(chan error, 1)
	go func() { closeDone <- manager.Close() }()
	select {
	case err := <-closeDone:
		t.Fatalf("Close returned during blocked partial-attach rollback: %v", err)
	case <-time.After(75 * time.Millisecond):
	}
	release()
	if err := <-closeDone; !errors.Is(err, rollbackErr) {
		t.Fatalf("Close error = %v; want rollback failure", err)
	}
	if err := waitCaptureError(t, done); !errors.Is(err, rollbackErr) {
		t.Fatalf("RunCapture error = %v; want rollback failure", err)
	}
	if len(out) != 0 {
		t.Fatalf("partial attach emitted %d events", len(out))
	}
	if err := manager.Close(); !errors.Is(err, rollbackErr) {
		t.Fatalf("second Close error = %v; want retained rollback failure", err)
	}
}

func TestGenerationMovingHostInterfaceCleansOldOwnershipAndMap(t *testing.T) {
	manager, _, sessions, tc := newFakeManager(t)
	_, _, firstDone := startFakeCapture(t, manager, managerRequest(managerSessionA, 1), 11)
	cancelSecond, _, secondDone := startFakeCapture(t, manager, managerRequest(managerSessionA, 2), 12)
	defer cancelSecond()
	if err := waitCaptureError(t, firstDone); !errors.Is(err, context.Canceled) {
		t.Fatalf("old host capture error = %v; want context.Canceled", err)
	}

	manager.mu.Lock()
	_, oldInterfaceRegistered := manager.byInterface[11]
	newInterfaceOwner := manager.byInterface[12]
	manager.mu.Unlock()
	if oldInterfaceRegistered {
		t.Fatal("old host interface remained registered after cross-interface replacement")
	}
	if newInterfaceOwner == nil || newInterfaceOwner.generation != 2 {
		t.Fatal("new host interface is not owned by replacement generation")
	}
	sessions.mu.Lock()
	_, oldMapExists := sessions.values[11]
	newCfg, newMapExists := sessions.values[12]
	deletes := append([]uint32(nil), sessions.deletes...)
	sessions.mu.Unlock()
	if oldMapExists || !newMapExists || newCfg.Generation != 2 {
		t.Fatalf("session map after move: old exists=%v new exists=%v generation=%d", oldMapExists, newMapExists, newCfg.Generation)
	}
	if len(deletes) == 0 || deletes[0] != 11 {
		t.Fatalf("session map deletions = %v; want old ifindex 11", deletes)
	}
	if got := tc.countNamed(kubeCAPFilterName); got != 2 {
		t.Fatalf("KubeCAP filters after move = %d; want only new ingress/egress", got)
	}
	cancelSecond()
	if err := waitCaptureError(t, secondDone); !errors.Is(err, context.Canceled) {
		t.Fatalf("new host capture cancellation = %v; want context.Canceled", err)
	}
}

func TestCapturePublishesKernelAndDispatchStats(t *testing.T) {
	manager, reader, sessions, _ := newFakeManager(t)
	manager.statsInterval = 10 * time.Millisecond
	cancel, out, done := startFakeCapture(t, manager, managerRequest(managerSessionA, 5), 11)
	defer cancel()
	reader.results <- fakeReadResult{record: ringbuf.Record{RawSample: managerRawRecord(managerSessionA, 5, 1500, 1, 3, []byte{1, 2, 3})}}
	if packet := receivePacket(t, out); packet.Sequence != 1 {
		t.Fatalf("packet sequence = %d; want 1", packet.Sequence)
	}
	sessions.mu.Lock()
	cfg := sessions.values[11]
	cfg.RateDropped = 7
	cfg.PacketRateDropped = 4
	cfg.ByteRateDropped = 3
	cfg.RingbufDropped = 9
	sessions.values[11] = cfg
	sessions.mu.Unlock()

	select {
	case event := <-out:
		if event.Stats == nil {
			t.Fatalf("event = %#v; want Stats", event)
		}
		stats := *event.Stats
		if stats.Received != 1 || stats.Sent != 1 || stats.RateDropped != 7 || stats.PacketRateDropped != 4 || stats.ByteRateDropped != 3 || stats.RingBufferDropped != 9 || stats.QueueDropped != 0 {
			t.Fatalf("stats = %#v; want received/sent 1 and kernel drops 7/9", stats)
		}
	case err := <-done:
		t.Fatalf("RunCapture returned before Stats: %v", err)
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for Stats")
	}
}

func TestCaptureEmitsTerminalStatsOnCancellation(t *testing.T) {
	manager, reader, sessions, _ := newFakeManager(t)
	manager.statsInterval = time.Hour
	cancel, out, done := startFakeCapture(t, manager, managerRequest(managerSessionA, 5), 11)
	reader.results <- fakeReadResult{record: ringbuf.Record{RawSample: managerRawRecord(managerSessionA, 5, 1500, 1, 3, []byte{1, 2, 3})}}
	if packet := receivePacket(t, out); packet.Sequence != 1 {
		t.Fatalf("packet sequence = %d; want 1", packet.Sequence)
	}
	sessions.mu.Lock()
	cfg := sessions.values[11]
	cfg.RateDropped = 7
	cfg.PacketRateDropped = 4
	cfg.ByteRateDropped = 3
	cfg.RingbufDropped = 9
	sessions.values[11] = cfg
	sessions.mu.Unlock()
	cancel()
	if err := waitCaptureError(t, done); !errors.Is(err, context.Canceled) {
		t.Fatalf("capture cancellation error=%v", err)
	}
	var terminal *capture.Stats
	for len(out) > 0 {
		event := <-out
		if event.Stats != nil {
			terminal = event.Stats
		}
	}
	if terminal == nil || terminal.Received != 1 || terminal.Sent != 1 || terminal.RateDropped != 7 || terminal.PacketRateDropped != 4 || terminal.ByteRateDropped != 3 || terminal.RingBufferDropped != 9 {
		t.Fatalf("terminal Stats=%#v, want final kernel and dispatch counters", terminal)
	}
}

func TestCaptureSetupFailureIsCapabilityErrorWithoutEvents(t *testing.T) {
	manager, _, _, tc := newFakeManager(t)
	tc.addErr = unix.EPERM
	out := make(chan capture.Event, 1)
	err := manager.RunCapture(context.Background(), managerRequest(managerSessionA, 1), 11, out)
	var capability *capture.CapabilityError
	if !errors.As(err, &capability) || !errors.Is(err, unix.EPERM) {
		t.Fatalf("RunCapture error = %v; want CapabilityError wrapping EPERM", err)
	}
	if len(out) != 0 || tc.countNamed(kubeCAPFilterName) != 0 {
		t.Fatalf("failed setup emitted events or leaked filters: events=%d filters=%d", len(out), tc.countNamed(kubeCAPFilterName))
	}
}

func assertTerminalFailureRejectsCapture(t *testing.T, manager *Manager, sessions *fakeSessionMap, tc *fakeTC, wantErr error) {
	t.Helper()
	assertTerminalFailureRejectsCaptureOn(t, manager, sessions, tc, managerRequest(managerSessionA, 99), 12, wantErr)
}

func assertTerminalFailureRejectsCaptureOn(t *testing.T, manager *Manager, sessions *fakeSessionMap, tc *fakeTC, req capture.Request, hostIfIndex int, wantErr error) {
	t.Helper()
	updatesBefore, addsBefore := fakeCounts(sessions, tc)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	out := make(chan capture.Event, 1)
	done := make(chan error, 1)
	go func() { done <- manager.RunCapture(ctx, req, hostIfIndex, out) }()
	select {
	case err := <-done:
		var capability *capture.CapabilityError
		if err == nil || errors.As(err, &capability) {
			t.Fatalf("capture after terminal failure = %v; want plain terminal error", err)
		}
		if wantErr != nil && !errors.Is(err, wantErr) {
			t.Fatalf("capture after terminal failure = %v; want wrapped %v", err, wantErr)
		}
	case <-time.After(100 * time.Millisecond):
		cancel()
		<-done
		t.Fatal("capture after terminal failure reached map/TC setup and blocked")
	}
	if len(out) != 0 {
		t.Fatalf("capture after terminal failure emitted %d events", len(out))
	}
	if updates, adds := fakeCounts(sessions, tc); updates != updatesBefore || adds != addsBefore {
		t.Fatalf("terminal capture setup changed counts: updates %d -> %d, adds %d -> %d", updatesBefore, updates, addsBefore, adds)
	}
}

func TestRingReadFailureAfterAttachIsNotCapabilityError(t *testing.T) {
	manager, reader, sessions, tc := newFakeManager(t)
	readErr := errors.New("ring read failed")
	cancel, _, done := startFakeCapture(t, manager, managerRequest(managerSessionA, 1), 11)
	defer cancel()
	reader.results <- fakeReadResult{err: readErr}
	select {
	case err := <-done:
		var capability *capture.CapabilityError
		if !errors.Is(err, readErr) || errors.As(err, &capability) {
			t.Fatalf("runtime error = %v; want plain ring read error", err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("RunCapture did not receive ring reader failure")
	}
	assertTerminalFailureRejectsCapture(t, manager, sessions, tc, readErr)
}

func TestMalformedRingRecordIsRuntimeError(t *testing.T) {
	manager, reader, sessions, tc := newFakeManager(t)
	cancel, _, done := startFakeCapture(t, manager, managerRequest(managerSessionA, 1), 11)
	defer cancel()
	reader.results <- fakeReadResult{record: ringbuf.Record{RawSample: make([]byte, 44)}}
	select {
	case err := <-done:
		var capability *capture.CapabilityError
		if err == nil || errors.As(err, &capability) {
			t.Fatalf("malformed record error = %v; want plain runtime error", err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("RunCapture did not reject malformed ring record")
	}
	assertTerminalFailureRejectsCapture(t, manager, sessions, tc, nil)
}

func TestAttachAllocatesUnusedPriorityWithoutReplacingForeignFilters(t *testing.T) {
	manager, _, _, tc := newFakeManager(t)
	for _, parent := range []uint32{netlink.HANDLE_MIN_INGRESS, netlink.HANDLE_MIN_EGRESS} {
		foreign := &netlink.BpfFilter{FilterAttrs: netlink.FilterAttrs{LinkIndex: 11, Parent: parent, Priority: 1, Protocol: unix.ETH_P_ALL}, Name: "cni"}
		if err := tc.FilterAdd(foreign); err != nil {
			t.Fatal(err)
		}
	}
	cancel, _, done := startFakeCapture(t, manager, managerRequest(managerSessionA, 1), 11)
	tc.mu.Lock()
	for key, filter := range tc.filters {
		if key.link == 11 && filter.(*netlink.BpfFilter).Name == kubeCAPFilterName && key.priority != 2 {
			tc.mu.Unlock()
			cancel()
			t.Fatalf("KubeCAP filter priority = %d; want first unused priority 2", key.priority)
		}
	}
	tc.mu.Unlock()
	cancel()
	<-done
	if got := tc.countNamed("cni"); got != 2 {
		t.Fatalf("foreign filters after detach = %d; want 2", got)
	}
	if got := tc.countNamed(kubeCAPFilterName); got != 0 {
		t.Fatalf("KubeCAP filters after detach = %d; want 0", got)
	}
}

func TestManagerCloseStopsCapturesAndIsIdempotent(t *testing.T) {
	manager, reader, _, tc := newFakeManager(t)
	_, _, done := startFakeCapture(t, manager, managerRequest(managerSessionA, 1), 11)
	if err := manager.Close(); err != nil {
		t.Fatalf("Close() = %v", err)
	}
	select {
	case err := <-done:
		if !errors.Is(err, errManagerClosed) {
			t.Fatalf("RunCapture error after Close = %v; want errManagerClosed", err)
		}
	default:
		t.Fatal("Close returned before RunCapture finished cleanup")
	}
	if got := tc.countNamed(kubeCAPFilterName); got != 0 {
		t.Fatalf("filters after Close = %d; want 0", got)
	}
	select {
	case <-reader.done:
	default:
		t.Fatal("Close did not close ring reader")
	}
	if err := manager.Close(); err != nil {
		t.Fatalf("second Close() = %v", err)
	}
}

func TestCloseWaitsForReplacedCleanupAndJoinsDetachError(t *testing.T) {
	manager, _, _, tc := newFakeManager(t)
	_, _, firstDone := startFakeCapture(t, manager, managerRequest(managerSessionA, 1), 11)

	deleteStarted := make(chan struct{})
	releaseDelete := make(chan struct{})
	var releaseOnce sync.Once
	release := func() { releaseOnce.Do(func() { close(releaseDelete) }) }
	defer release()
	detachErr := errors.New("blocked detach failed")
	tc.setDeleteHook(func(filter netlink.Filter) error {
		if filter.Attrs().Parent != netlink.HANDLE_MIN_INGRESS {
			return nil
		}
		select {
		case <-deleteStarted:
		default:
			close(deleteStarted)
		}
		<-releaseDelete
		return detachErr
	})
	cancelSecond, _, secondDone := beginFakeCapture(manager, managerRequest(managerSessionA, 2), 11)
	defer cancelSecond()
	select {
	case <-deleteStarted:
	case <-time.After(3 * time.Second):
		t.Fatal("replaced generation did not begin detach")
	}

	closeDone := make(chan error, 1)
	go func() { closeDone <- manager.Close() }()
	select {
	case err := <-closeDone:
		t.Fatalf("Close returned while replaced cleanup was blocked: %v", err)
	case <-time.After(75 * time.Millisecond):
	}
	release()
	if err := <-closeDone; !errors.Is(err, detachErr) {
		t.Fatalf("Close error = %v; want joined detach failure", err)
	}
	if err := waitCaptureError(t, firstDone); !errors.Is(err, detachErr) {
		t.Fatalf("first generation error = %v; want detach failure", err)
	}
	if err := waitCaptureError(t, secondDone); !errors.Is(err, detachErr) {
		t.Fatalf("replacement error = %v; want inherited detach failure", err)
	}
	if err := manager.Close(); !errors.Is(err, detachErr) {
		t.Fatalf("second Close error = %v; want retained detach failure", err)
	}
}

func TestStartupRemovesOnlyExactKubeCAPFilters(t *testing.T) {
	reader := newFakeRingReader()
	tc := newFakeTC()
	link := &netlink.Dummy{LinkAttrs: netlink.LinkAttrs{Index: 20, Name: "veth20"}}
	tc.links = []netlink.Link{link}
	filters := []*netlink.BpfFilter{
		{FilterAttrs: netlink.FilterAttrs{LinkIndex: 20, Parent: netlink.HANDLE_MIN_INGRESS, Priority: 1, Protocol: unix.ETH_P_ALL}, Name: kubeCAPFilterName},
		{FilterAttrs: netlink.FilterAttrs{LinkIndex: 20, Parent: netlink.HANDLE_MIN_EGRESS, Priority: 2, Protocol: unix.ETH_P_ALL}, Name: kubeCAPFilterName},
		{FilterAttrs: netlink.FilterAttrs{LinkIndex: 20, Parent: netlink.HANDLE_MIN_INGRESS, Priority: 3, Protocol: unix.ETH_P_ALL}, Name: kubeCAPFilterName + "-other"},
		{FilterAttrs: netlink.FilterAttrs{LinkIndex: 20, Parent: netlink.HANDLE_MIN_EGRESS, Priority: 4, Protocol: unix.ETH_P_ALL}, Name: "capture_egress"},
	}
	for _, filter := range filters {
		if err := tc.FilterAdd(filter); err != nil {
			t.Fatal(err)
		}
	}
	manager, err := newManagerWithDependencies(reader, newFakeSessionMap(), tc, NewClockConverter(0, time.Unix(0, 0)))
	if err != nil {
		t.Fatal(err)
	}
	defer manager.Close()
	if got := tc.countNamed(kubeCAPFilterName); got != 0 {
		t.Fatalf("stale KubeCAP filters = %d; want 0", got)
	}
	if got := tc.countNamed(kubeCAPFilterName + "-other"); got != 1 {
		t.Fatalf("similarly named foreign filters = %d; want 1", got)
	}
	if got := tc.countNamed("capture_egress"); got != 1 {
		t.Fatalf("Task 6-named foreign filters = %d; want 1", got)
	}
}

type fakeCaptureManager struct {
	run   func(context.Context, capture.Request, int, chan<- capture.Event) error
	close func() error
}

func (m fakeCaptureManager) RunCapture(ctx context.Context, req capture.Request, hostIfIndex int, out chan<- capture.Event) error {
	return m.run(ctx, req, hostIfIndex, out)
}

func (m fakeCaptureManager) Close() error {
	if m.close != nil {
		return m.close()
	}
	return nil
}

type fakeEngineLocator struct {
	pid        int
	host       target.HostInterface
	pidErr     error
	hostErr    error
	gotID      string
	gotHostPID int
}

func (l *fakeEngineLocator) FindPID(id string) (int, error) {
	l.gotID = id
	return l.pid, l.pidErr
}

func (l *fakeEngineLocator) NetworkNamespace(int) string { return "" }

func (l *fakeEngineLocator) HostInterface(_ context.Context, pid int) (target.HostInterface, error) {
	l.gotHostPID = pid
	return l.host, l.hostErr
}

func TestEngineLocatesHostPeerAndDelegates(t *testing.T) {
	locator := &fakeEngineLocator{pid: 42, host: target.HostInterface{Name: "veth42", PeerIfIndex: 142}}
	req := managerRequest(managerSessionA, 4)
	called := false
	manager := fakeCaptureManager{run: func(_ context.Context, got capture.Request, hostIfIndex int, out chan<- capture.Event) error {
		called = true
		if !reflect.DeepEqual(got, req) || hostIfIndex != 142 {
			t.Errorf("RunCapture request/index = %#v/%d; want %#v/142", got, hostIfIndex, req)
		}
		out <- capture.Event{Info: &capture.Info{Mode: capture.ModeEBPF}}
		return context.Canceled
	}}
	engine := &Engine{locator: locator, manager: manager}
	out := make(chan capture.Event, 1)
	if err := engine.Run(context.Background(), req, out); !errors.Is(err, context.Canceled) {
		t.Fatalf("Run error = %v; want manager error unchanged", err)
	}
	if !called || locator.gotID != req.ContainerID || locator.gotHostPID != 42 || len(out) != 1 {
		t.Fatalf("delegation failed: called=%v locator=%#v events=%d", called, locator, len(out))
	}
}

func TestEngineHostInterfaceFailureFallsBackBeforeEvents(t *testing.T) {
	hostErr := errors.New("no peer")
	locator := &fakeEngineLocator{pid: 42, hostErr: hostErr}
	manager := fakeCaptureManager{run: func(context.Context, capture.Request, int, chan<- capture.Event) error {
		t.Fatal("RunCapture called without host interface")
		return nil
	}}
	engine := &Engine{locator: locator, manager: manager}
	out := make(chan capture.Event, 1)
	err := engine.Run(context.Background(), managerRequest(managerSessionA, 1), out)
	var capability *capture.CapabilityError
	if !errors.As(err, &capability) || !errors.Is(err, hostErr) || len(out) != 0 {
		t.Fatalf("Run error/events = %v/%d; want pre-event CapabilityError", err, len(out))
	}
}
