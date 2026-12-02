//go:build linux

package ebpf

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"sync"
	"sync/atomic"
	"time"

	ciliumbpf "github.com/cilium/ebpf"
	"github.com/cilium/ebpf/ringbuf"
	"github.com/cilium/ebpf/rlimit"
	"github.com/google/uuid"
	"github.com/kubenetworks/kubecap/internal/capture"
	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"
)

const (
	kubeCAPFilterName = "kubecap"
	ringDataOffset    = 45
	maxRingDataLen    = 2048
)

var errManagerClosed = errors.New("eBPF manager is closed")

type ringReader interface {
	Read() (ringbuf.Record, error)
	Close() error
}

type sessionMap interface {
	Update(key, value interface{}, flags ciliumbpf.MapUpdateFlags) error
	Delete(key interface{}) error
	Lookup(key, value interface{}) error
}

type tcBackend interface {
	LinkList() ([]netlink.Link, error)
	QdiscAdd(netlink.Qdisc) error
	FilterAdd(netlink.Filter) error
	FilterDel(netlink.Filter) error
	FilterList(netlink.Link, uint32) ([]netlink.Filter, error)
}

type netlinkTC struct{}

func (netlinkTC) LinkList() ([]netlink.Link, error) { return netlink.LinkList() }
func (netlinkTC) QdiscAdd(qdisc netlink.Qdisc) error {
	return netlink.QdiscAdd(qdisc)
}
func (netlinkTC) FilterAdd(filter netlink.Filter) error { return netlink.FilterAdd(filter) }
func (netlinkTC) FilterDel(filter netlink.Filter) error { return netlink.FilterDel(filter) }
func (netlinkTC) FilterList(link netlink.Link, parent uint32) ([]netlink.Filter, error) {
	return netlink.FilterList(link, parent)
}

type captureSubscriber struct {
	sessionID   string
	id          uuid.UUID
	generation  uint64
	hostIfIndex int
	packets     chan capture.Packet
	runtimeErr  chan error
	done        chan struct{}
	cancel      context.CancelFunc

	cleanupMu  sync.Mutex
	cleanupErr error

	sequence     atomic.Uint64
	received     atomic.Uint64
	sent         atomic.Uint64
	queueDropped atomic.Uint64
}

func (s *captureSubscriber) fail(err error) {
	select {
	case s.runtimeErr <- err:
	default:
	}
	s.cancel()
}

func (s *captureSubscriber) publishCleanupResult(err error) {
	s.cleanupMu.Lock()
	s.cleanupErr = err
	s.cleanupMu.Unlock()
}

func (s *captureSubscriber) cleanupResult() error {
	s.cleanupMu.Lock()
	defer s.cleanupMu.Unlock()
	return s.cleanupErr
}

type tcAttachment struct {
	ingress *netlink.BpfFilter
	egress  *netlink.BpfFilter
}

// Manager owns one eBPF collection and demultiplexes its shared ring buffer.
type Manager struct {
	mu          sync.Mutex
	attachMu    sync.Mutex
	reader      ringReader
	objects     *bpfObjects
	sessionMap  sessionMap
	tc          tcBackend
	registry    *GenerationRegistry
	subscribers map[uuid.UUID]*captureSubscriber
	active      map[*captureSubscriber]struct{}
	bySession   map[string]*captureSubscriber
	byInterface map[int]*captureSubscriber
	terminalErr error
	clock       ClockConverter

	interfaceByIndex func(int) (*net.Interface, error)
	statsInterval    time.Duration
	readDone         chan struct{}
	closed           bool
	closeOnce        sync.Once
	closeErr         error
}

// NewManager loads the collection, removes stale KubeCAP filters, and starts
// the single shared ring-buffer reader.
func NewManager() (*Manager, error) {
	if err := rlimit.RemoveMemlock(); err != nil {
		return nil, capabilityError(fmt.Errorf("remove eBPF memlock limit: %w", err))
	}
	objects := new(bpfObjects)
	if err := loadBpfObjects(objects, nil); err != nil {
		return nil, capabilityError(fmt.Errorf("load eBPF capture objects: %w", err))
	}
	reader, err := ringbuf.NewReader(objects.Events)
	if err != nil {
		_ = objects.Close()
		return nil, capabilityError(fmt.Errorf("open eBPF ring buffer: %w", err))
	}
	clock, err := readClockConverter()
	if err != nil {
		_ = reader.Close()
		_ = objects.Close()
		return nil, capabilityError(err)
	}
	manager, err := newManagerWithDependencies(reader, objects.Sessions, netlinkTC{}, clock)
	if err != nil {
		_ = objects.Close()
		return nil, capabilityError(err)
	}
	manager.objects = objects
	return manager, nil
}

func newManagerWithDependencies(reader ringReader, sessions sessionMap, tc tcBackend, clock ClockConverter) (*Manager, error) {
	manager := &Manager{
		reader:           reader,
		sessionMap:       sessions,
		tc:               tc,
		registry:         NewGenerationRegistry(),
		subscribers:      make(map[uuid.UUID]*captureSubscriber),
		active:           make(map[*captureSubscriber]struct{}),
		bySession:        make(map[string]*captureSubscriber),
		byInterface:      make(map[int]*captureSubscriber),
		clock:            clock,
		interfaceByIndex: net.InterfaceByIndex,
		statsInterval:    5 * time.Second,
		readDone:         make(chan struct{}),
	}
	if err := manager.removeStaleFilters(); err != nil {
		_ = reader.Close()
		return nil, err
	}
	go manager.readLoop()
	return manager, nil
}

func readClockConverter() (ClockConverter, error) {
	read := func() (uint64, time.Time, error) {
		var monotonic, realtime unix.Timespec
		if err := unix.ClockGettime(unix.CLOCK_MONOTONIC, &monotonic); err != nil {
			return 0, time.Time{}, fmt.Errorf("read CLOCK_MONOTONIC: %w", err)
		}
		if err := unix.ClockGettime(unix.CLOCK_REALTIME, &realtime); err != nil {
			return 0, time.Time{}, fmt.Errorf("read CLOCK_REALTIME: %w", err)
		}
		return uint64(monotonic.Nano()), time.Unix(realtime.Unix()), nil
	}
	if _, _, err := read(); err != nil {
		return ClockConverter{}, err
	}
	return newClockConverter(read), nil
}

// RunCapture registers a session before attaching its TC filters. Ordinary
// setup failures precede the initial Info event and are capability errors;
// predecessor cleanup and terminal reader failures remain runtime errors.
func (m *Manager) RunCapture(ctx context.Context, req capture.Request, hostIfIndex int, out chan<- capture.Event) (returnErr error) {
	if err := m.terminalFailure(); err != nil {
		return err
	}
	cfg, err := configFromRequest(req)
	if err != nil {
		return capabilityError(fmt.Errorf("configure eBPF capture: %w", err))
	}
	if hostIfIndex <= 0 {
		return capabilityError(fmt.Errorf("invalid host interface index %d", hostIfIndex))
	}
	hostInterface, err := m.interfaceByIndex(hostIfIndex)
	if err != nil {
		return capabilityError(fmt.Errorf("resolve host interface %d: %w", hostIfIndex, err))
	}
	id, err := uuid.Parse(req.SessionID)
	if err != nil {
		return capabilityError(fmt.Errorf("parse session UUID: %w", err))
	}

	runCtx, cancel := context.WithCancel(ctx)
	subscriber := &captureSubscriber{
		sessionID: req.SessionID, id: id, generation: req.Generation, hostIfIndex: hostIfIndex,
		packets: make(chan capture.Packet, 256), runtimeErr: make(chan error, 1), done: make(chan struct{}), cancel: cancel,
	}
	old, err := m.register(subscriber)
	if err != nil {
		cancel()
		if terminalErr := m.terminalFailure(); terminalErr != nil {
			return terminalErr
		}
		return capabilityError(err)
	}
	var attachment *tcAttachment
	var predecessorCleanupErr error
	defer func() {
		cleanupErr := m.cleanupCapture(subscriber, attachment)
		subscriber.publishCleanupResult(errors.Join(predecessorCleanupErr, cleanupErr))
		m.mu.Lock()
		delete(m.active, subscriber)
		m.mu.Unlock()
		cancel()
		close(subscriber.done)
		if cleanupErr != nil {
			returnErr = errors.Join(returnErr, cleanupErr)
		}
	}()

	if old != nil {
		old.fail(context.Canceled)
		<-old.done
		predecessorCleanupErr = old.cleanupResult()
		if predecessorCleanupErr != nil {
			return fmt.Errorf("predecessor capture cleanup failed: %w", predecessorCleanupErr)
		}
		if err := runCtx.Err(); err != nil {
			return err
		}
	}

	if err := m.sessionMap.Update(uint32(hostIfIndex), cfg, ciliumbpf.UpdateAny); err != nil {
		return capabilityError(fmt.Errorf("configure host interface %d: %w", hostIfIndex, err))
	}
	attachment, err = m.attach(hostIfIndex)
	if err != nil {
		return capabilityError(err)
	}
	info := capture.Info{
		Mode: capture.ModeEBPF, LinkType: 1, HostInterface: hostInterface.Name, FallbackReason: req.FallbackReason,
	}
	if err := emitCaptureEvent(runCtx, out, capture.Event{Info: &info}); err != nil {
		return err
	}
	defer func() {
		// The RPC finish path drains events while it cancels the engine. Keep a
		// live, bounded cleanup context so the last kernel counters are emitted
		// before cleanupCapture deletes the Session's config map entry.
		statsCtx, cancelStats := context.WithTimeout(context.WithoutCancel(runCtx), 10*time.Second)
		defer cancelStats()
		if err := m.emitStats(statsCtx, subscriber, out); err != nil {
			returnErr = errors.Join(returnErr, err)
		}
	}()

	ticker := time.NewTicker(m.statsInterval)
	defer ticker.Stop()
	for {
		select {
		case packet := <-subscriber.packets:
			if err := emitCaptureEvent(runCtx, out, capture.Event{Packet: &packet}); err != nil {
				return err
			}
			subscriber.sent.Add(1)
		case <-ticker.C:
			if err := m.emitStats(runCtx, subscriber, out); err != nil {
				return err
			}
		case err := <-subscriber.runtimeErr:
			return err
		case <-runCtx.Done():
			select {
			case err := <-subscriber.runtimeErr:
				return err
			default:
				return runCtx.Err()
			}
		}
	}
}

func (m *Manager) register(subscriber *captureSubscriber) (*captureSubscriber, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.terminalErr != nil {
		return nil, m.terminalErr
	}
	if m.closed {
		return nil, errManagerClosed
	}
	if current := m.byInterface[subscriber.hostIfIndex]; current != nil && current.sessionID != subscriber.sessionID {
		return nil, fmt.Errorf("host interface %d is already captured by session %s", subscriber.hostIfIndex, current.sessionID)
	}
	old := m.bySession[subscriber.sessionID]
	m.registry.Replace(subscriber.sessionID, subscriber.generation)
	m.bySession[subscriber.sessionID] = subscriber
	m.subscribers[subscriber.id] = subscriber
	m.active[subscriber] = struct{}{}
	m.byInterface[subscriber.hostIfIndex] = subscriber
	return old, nil
}

func (m *Manager) cleanupCapture(subscriber *captureSubscriber, attachment *tcAttachment) error {
	var cleanupErr, detachErr error
	if attachment != nil {
		for _, filter := range []*netlink.BpfFilter{attachment.ingress, attachment.egress} {
			if filter == nil {
				continue
			}
			if err := m.tc.FilterDel(filter); err != nil && !isMissingTCObject(err) {
				filterErr := fmt.Errorf("detach %s filter: %w", filter.Name, err)
				detachErr = errors.Join(detachErr, filterErr)
				cleanupErr = errors.Join(cleanupErr, filterErr)
			}
		}
	}
	if detachErr != nil {
		// Publish terminal ownership loss before unregistering or starting a
		// potentially blocking map deletion, closing the fresh-registration window.
		m.failAll(detachErr)
	}

	m.mu.Lock()
	current := m.bySession[subscriber.sessionID] == subscriber
	if current {
		delete(m.bySession, subscriber.sessionID)
		delete(m.subscribers, subscriber.id)
		m.registry.Remove(subscriber.sessionID, subscriber.generation)
	}
	if m.byInterface[subscriber.hostIfIndex] == subscriber {
		delete(m.byInterface, subscriber.hostIfIndex)
	}
	m.mu.Unlock()

	// Replacements wait for this cleanup before updating either the old or new
	// ifindex, so deleting this subscriber's own map key cannot erase a new config.
	if err := m.sessionMap.Delete(uint32(subscriber.hostIfIndex)); err != nil && !errors.Is(err, ciliumbpf.ErrKeyNotExist) {
		cleanupErr = errors.Join(cleanupErr, fmt.Errorf("remove host interface %d session config: %w", subscriber.hostIfIndex, err))
	}
	return cleanupErr
}

func (m *Manager) attach(hostIfIndex int) (*tcAttachment, error) {
	m.attachMu.Lock()
	defer m.attachMu.Unlock()

	qdisc := &netlink.Clsact{QdiscAttrs: netlink.QdiscAttrs{
		LinkIndex: hostIfIndex, Handle: netlink.MakeHandle(0xffff, 0), Parent: netlink.HANDLE_CLSACT,
	}}
	if err := m.tc.QdiscAdd(qdisc); err != nil && !errors.Is(err, unix.EEXIST) {
		return nil, fmt.Errorf("add clsact to host interface %d: %w", hostIfIndex, err)
	}
	link := &netlink.Dummy{LinkAttrs: netlink.LinkAttrs{Index: hostIfIndex}}
	ingressFilters, err := m.tc.FilterList(link, netlink.HANDLE_MIN_INGRESS)
	if err != nil {
		return nil, fmt.Errorf("list ingress filters on host interface %d: %w", hostIfIndex, err)
	}
	egressFilters, err := m.tc.FilterList(link, netlink.HANDLE_MIN_EGRESS)
	if err != nil {
		return nil, fmt.Errorf("list egress filters on host interface %d: %w", hostIfIndex, err)
	}
	priority, err := availablePriority(ingressFilters, egressFilters)
	if err != nil {
		return nil, fmt.Errorf("allocate TC priority on host interface %d: %w", hostIfIndex, err)
	}

	ingressFD, egressFD := -1, -1
	if m.objects != nil {
		ingressFD = m.objects.CaptureIngress.FD()
		egressFD = m.objects.CaptureEgress.FD()
	}
	attachment := &tcAttachment{}
	ingress := newKubeCAPFilter(hostIfIndex, netlink.HANDLE_MIN_INGRESS, priority, ingressFD)
	if err := m.tc.FilterAdd(ingress); err != nil {
		return attachment, fmt.Errorf("attach ingress filter to host interface %d: %w", hostIfIndex, err)
	}
	attachment.ingress = ingress
	egress := newKubeCAPFilter(hostIfIndex, netlink.HANDLE_MIN_EGRESS, priority, egressFD)
	if err := m.tc.FilterAdd(egress); err != nil {
		// Return partial ownership so RunCapture's deferred cleanup publishes any
		// ingress detach failure to successors and Close.
		return attachment, fmt.Errorf("attach egress filter to host interface %d: %w", hostIfIndex, err)
	}
	attachment.egress = egress
	return attachment, nil
}

func newKubeCAPFilter(hostIfIndex int, parent uint32, priority uint16, fd int) *netlink.BpfFilter {
	return &netlink.BpfFilter{
		FilterAttrs: netlink.FilterAttrs{
			LinkIndex: hostIfIndex, Parent: parent, Handle: netlink.MakeHandle(0, 1),
			Protocol: unix.ETH_P_ALL, Priority: priority,
		},
		Fd: fd, Name: kubeCAPFilterName, DirectAction: true,
	}
}

func availablePriority(filterGroups ...[]netlink.Filter) (uint16, error) {
	used := make(map[uint16]bool)
	for _, filters := range filterGroups {
		for _, filter := range filters {
			used[filter.Attrs().Priority] = true
		}
	}
	for priority := uint16(1); priority != 0; priority++ {
		if !used[priority] {
			return priority, nil
		}
	}
	return 0, errors.New("all TC priorities are in use")
}

func (m *Manager) removeStaleFilters() error {
	links, err := m.tc.LinkList()
	if err != nil {
		return fmt.Errorf("list links for stale TC cleanup: %w", err)
	}
	for _, link := range links {
		for _, parent := range []uint32{netlink.HANDLE_MIN_INGRESS, netlink.HANDLE_MIN_EGRESS} {
			filters, err := m.tc.FilterList(link, parent)
			if err != nil {
				if isMissingTCObject(err) {
					continue
				}
				return fmt.Errorf("list TC filters on link %d: %w", link.Attrs().Index, err)
			}
			for _, filter := range filters {
				bpfFilter, ok := filter.(*netlink.BpfFilter)
				if !ok || bpfFilter.Name != kubeCAPFilterName {
					continue
				}
				if err := m.tc.FilterDel(filter); err != nil && !isMissingTCObject(err) {
					return fmt.Errorf("remove stale KubeCAP filter on link %d: %w", link.Attrs().Index, err)
				}
			}
		}
	}
	return nil
}

func isMissingTCObject(err error) bool {
	return errors.Is(err, unix.ENOENT) || errors.Is(err, unix.ENODEV) || errors.Is(err, unix.ENXIO)
}

func (m *Manager) readLoop() {
	defer close(m.readDone)
	for {
		record, err := m.reader.Read()
		if err != nil {
			if errors.Is(err, ringbuf.ErrClosed) {
				return
			}
			m.failAll(fmt.Errorf("read eBPF ring buffer: %w", err))
			return
		}
		if err := m.dispatch(record.RawSample); err != nil {
			m.failAll(err)
			return
		}
	}
}

func (m *Manager) dispatch(sample []byte) error {
	if len(sample) < ringDataOffset {
		return fmt.Errorf("decode eBPF ring record: short header: %d bytes", len(sample))
	}
	captured := binary.NativeEndian.Uint32(sample[40:44])
	if captured > maxRingDataLen {
		return fmt.Errorf("decode eBPF ring record: captured length %d exceeds %d", captured, maxRingDataLen)
	}
	if uint64(len(sample)) < uint64(ringDataOffset)+uint64(captured) {
		return fmt.Errorf("decode eBPF ring record: captured length %d exceeds sample size %d", captured, len(sample))
	}
	id, err := uuid.FromBytes(sample[:16])
	if err != nil {
		return fmt.Errorf("decode eBPF session UUID: %w", err)
	}

	m.mu.Lock()
	subscriber := m.subscribers[id]
	m.mu.Unlock()
	generation := binary.NativeEndian.Uint64(sample[16:24])
	if subscriber == nil || subscriber.generation != generation {
		return nil
	}
	direction := capture.DirectionUnknown
	switch sample[44] {
	case 1:
		direction = capture.DirectionIngress
	case 2:
		direction = capture.DirectionEgress
	}
	data := append([]byte(nil), sample[ringDataOffset:ringDataOffset+int(captured)]...)
	timestamp, err := m.clock.WallTime(binary.NativeEndian.Uint64(sample[24:32]))
	if err != nil {
		return fmt.Errorf("convert packet capture clock: %w", err)
	}
	packet := capture.Packet{
		SessionID: subscriber.sessionID, Generation: generation, Sequence: subscriber.sequence.Add(1),
		Timestamp: timestamp, LinkType: 1,
		Direction: direction, OriginalLength: binary.NativeEndian.Uint32(sample[36:40]), Data: data,
	}
	subscriber.received.Add(1)
	select {
	case subscriber.packets <- packet:
	default:
		subscriber.queueDropped.Add(1)
	}
	return nil
}

func (m *Manager) failAll(err error) {
	m.mu.Lock()
	if m.terminalErr == nil {
		m.terminalErr = fmt.Errorf("eBPF capture runtime: %w", err)
	}
	terminalErr := m.terminalErr
	subscribers := make([]*captureSubscriber, 0, len(m.active))
	for subscriber := range m.active {
		subscribers = append(subscribers, subscriber)
	}
	m.mu.Unlock()
	for _, subscriber := range subscribers {
		subscriber.fail(terminalErr)
	}
}

func (m *Manager) terminalFailure() error {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.terminalErr
}

func (m *Manager) emitStats(ctx context.Context, subscriber *captureSubscriber, out chan<- capture.Event) error {
	var cfg bpfSessionConfig
	if err := m.sessionMap.Lookup(uint32(subscriber.hostIfIndex), &cfg); err != nil {
		return fmt.Errorf("read eBPF capture stats: %w", err)
	}
	stats := capture.Stats{
		Received: subscriber.received.Load(), Sent: subscriber.sent.Load(),
		RateDropped: cfg.RateDropped, PacketRateDropped: cfg.PacketRateDropped, ByteRateDropped: cfg.ByteRateDropped,
		RingBufferDropped: cfg.RingbufDropped, QueueDropped: subscriber.queueDropped.Load(),
	}
	return emitCaptureEvent(ctx, out, capture.Event{Stats: &stats})
}

func emitCaptureEvent(ctx context.Context, out chan<- capture.Event, event capture.Event) error {
	select {
	case out <- event:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

// Close stops all captures and closes the reader, programs, and maps. It is
// safe to call more than once.
func (m *Manager) Close() error {
	m.closeOnce.Do(func() {
		m.mu.Lock()
		m.closed = true
		terminalErr := m.terminalErr
		subscribers := make([]*captureSubscriber, 0, len(m.active))
		for subscriber := range m.active {
			subscribers = append(subscribers, subscriber)
		}
		m.mu.Unlock()

		for _, subscriber := range subscribers {
			subscriber.fail(errManagerClosed)
		}
		var closeErrors []error
		if terminalErr != nil {
			closeErrors = append(closeErrors, terminalErr)
		}
		if m.reader != nil {
			if err := m.reader.Close(); err != nil {
				closeErrors = append(closeErrors, fmt.Errorf("close eBPF ring buffer: %w", err))
			}
		}
		if m.readDone != nil {
			<-m.readDone
		}
		for _, subscriber := range subscribers {
			<-subscriber.done
			if err := subscriber.cleanupResult(); err != nil {
				closeErrors = append(closeErrors, err)
			}
		}
		if m.objects != nil {
			if err := m.objects.Close(); err != nil {
				closeErrors = append(closeErrors, fmt.Errorf("close eBPF objects: %w", err))
			}
		}
		m.closeErr = errors.Join(closeErrors...)
	})
	return m.closeErr
}

func capabilityError(err error) error {
	var capability *capture.CapabilityError
	if errors.As(err, &capability) {
		return err
	}
	return &capture.CapabilityError{Err: err}
}
