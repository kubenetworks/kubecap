package protocol

import (
	"container/heap"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"sort"
	"strings"
	"sync"
	"time"
)

const (
	DefaultPerFlowLimit    = 1 << 20
	DefaultGlobalLimit     = 512 << 20
	DefaultConnectionLimit = 65536
	reassemblyIdleTime     = 2 * time.Minute
	correlationEntryBytes  = 256
	packetProvenanceBytes  = 16
	detectionRangeBytes    = 24
	pendingEntryBytes      = 64
	defaultMaxHTTPRequests = 128
	defaultMaxDNSQueries   = 256
)

type Direction uint8

const (
	DirectionClientToServer Direction = 0
	DirectionServerToClient Direction = 1
)

type Segment struct {
	ConnectionID    uint64
	Direction       Direction
	TCPSequence     uint32
	SYN, FIN, RST   bool
	PacketSequence  uint64
	PacketTimestamp time.Time
	Data            []byte
}

type ApplicationMessage struct {
	Protocol            string
	Summary             string
	Timestamp           time.Time
	Latency             time.Duration
	RedactedDetailsJSON []byte
	FullDetailsJSON     []byte
	PacketSequences     []uint64
}

type packetSpan struct {
	start, end      int
	packetSequences []uint64
}

type pendingSegment struct {
	data            []byte
	packetSequences []uint64
	spans           []packetSpan
}

type protocolKind uint8

const (
	protocolUnknown protocolKind = iota
	protocolHTTP1
	protocolDNS
	protocolNoMatch
)

type streamState struct {
	initialized bool
	closed      bool
	cursor      uint32
	pending     map[uint32]pendingSegment
	pendingEnds map[uint32]uint32
	finSet      bool
	finSequence uint32
	finPacket   uint64

	detection        []byte
	detectTimestamp  time.Time
	detectionRanges  []packetSpan
	detectionPackets map[uint64]struct{}
	detectScanned    int
	methodInvalid    bool
	methodDone       bool
	responseInvalid  bool
	firstLineDone    bool
	firstLineEnd     int
	dnsInvalid       bool

	http           *httpMessageParser
	dnsPrefix      [2]byte
	dnsPrefixBytes int
	dnsExpected    int
	dnsPayload     []byte
	dnsPackets     map[uint64]struct{}
}

type flowState struct {
	// Legacy inspection fields are retained for compatibility with the original
	// package tests. Production stream state is in directions.
	nextSequence       uint32
	pending            map[uint32][]byte
	buffered           int
	lastPacketSequence uint64
	disabled           bool
	stream             []byte
	streamPackets      []packetSpan
	lastSeen           time.Time
	finSequence        uint32
	finSet             bool

	directions    [2]*streamState
	protocol      protocolKind
	legacy        bool
	upgraded      bool
	nextMessageID uint64
	httpRequests  []*httpRequestContext
	httpDropped   int
	dnsQueries    map[uint16][]dnsRequestContext
	expiry        *expiryEntry
}

type expiryEntry struct {
	connectionID uint64
	deadline     time.Time
	index        int
}

type expiryHeap []*expiryEntry

func (h expiryHeap) Len() int           { return len(h) }
func (h expiryHeap) Less(i, j int) bool { return h[i].deadline.Before(h[j].deadline) }
func (h expiryHeap) Swap(i, j int) {
	h[i], h[j] = h[j], h[i]
	h[i].index = i
	h[j].index = j
}
func (h *expiryHeap) Push(value any) {
	entry := value.(*expiryEntry)
	entry.index = len(*h)
	*h = append(*h, entry)
}
func (h *expiryHeap) Pop() any {
	old := *h
	last := len(old) - 1
	entry := old[last]
	old[last] = nil
	entry.index = -1
	*h = old[:last]
	return entry
}

type Reassembler struct {
	mu                    sync.Mutex
	perFlow, global, used int
	flows                 map[uint64]*flowState
	now                   func() time.Time
	maxConnections        int
	maxHTTPRequests       int
	maxDNSQueries         int
	expiry                expiryHeap
	budget                *ReservationBudget
}

func NewReassembler(perFlow, global int) *Reassembler {
	return NewReassemblerWithBudget(perFlow, NewReservationBudget(global, nil))
}

func NewReassemblerWithBudget(perFlow int, budget *ReservationBudget) *Reassembler {
	if budget == nil {
		budget = NewReservationBudget(DefaultGlobalLimit, nil)
	}
	return &Reassembler{
		perFlow: perFlow, global: budget.Limit(), flows: make(map[uint64]*flowState),
		now: time.Now, maxConnections: DefaultConnectionLimit,
		maxHTTPRequests: defaultMaxHTTPRequests, maxDNSQueries: defaultMaxDNSQueries,
		budget: budget,
	}
}

// Accept is the compatibility API for a legacy client-to-server stream. New
// callers use AcceptSegment so each TCP direction has an independent cursor.
func (r *Reassembler) Accept(flowID uint64, tcpSequence uint32, data []byte, packetSequence uint64, fin bool) []ApplicationMessage {
	r.mu.Lock()
	defer r.mu.Unlock()
	now := r.now()
	r.expireIdle(now)
	flow := r.flows[flowID]
	if flow == nil {
		if len(data) == 0 && !fin {
			return nil
		}
		flow = r.createConnectionLocked(flowID, now, true)
		if flow == nil {
			return nil
		}
		direction := flow.directions[DirectionClientToServer]
		direction.initialized = true
		direction.cursor = 0
	}
	messages := r.acceptSegmentLocked(Segment{
		ConnectionID: flowID, Direction: DirectionClientToServer,
		TCPSequence: tcpSequence, FIN: fin, PacketSequence: packetSequence, Data: data,
	}, now)
	if flow = r.flows[flowID]; flow != nil && flow.directions[DirectionClientToServer].closed {
		r.removeConnectionLocked(flowID)
	}
	return messages
}

func (r *Reassembler) AcceptSegment(segment Segment) []ApplicationMessage {
	r.mu.Lock()
	defer r.mu.Unlock()
	now := r.now()
	r.expireIdle(now)
	return r.acceptSegmentLocked(segment, now)
}

// HasConnection reports whether an unexpired reassembly incarnation exists.
// Ingestion uses this to prevent a late SYN from reversing an established
// canonical direction; an expired flow no longer constrains a new handshake.
func (r *Reassembler) HasConnection(connectionID uint64) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.expireIdle(r.now())
	_, exists := r.flows[connectionID]
	return exists
}

// Close releases all reservations owned by this Session without touching other
// Sessions that happen to use the same numeric connection IDs.
func (r *Reassembler) Close() {
	r.mu.Lock()
	defer r.mu.Unlock()
	for id := range r.flows {
		r.removeConnectionLocked(id)
	}
}

func (r *Reassembler) acceptSegmentLocked(segment Segment, now time.Time) []ApplicationMessage {
	if segment.Direction > DirectionServerToClient {
		return nil
	}
	if segment.RST {
		r.removeConnectionLocked(segment.ConnectionID)
		return nil
	}
	flow := r.flows[segment.ConnectionID]
	if flow == nil {
		if !segment.SYN && len(segment.Data) == 0 && !segment.FIN {
			return nil
		}
		flow = r.createConnectionLocked(segment.ConnectionID, now, false)
		if flow == nil {
			return nil
		}
	}
	if !flow.disabled {
		r.touchConnectionLocked(flow, now)
	}
	flow.lastPacketSequence = segment.PacketSequence
	direction := flow.directions[segment.Direction]
	if direction.closed {
		return nil
	}
	sequence := segment.TCPSequence
	if segment.SYN {
		if !direction.initialized {
			direction.initialized = true
			direction.cursor = segment.TCPSequence + 1
		}
		sequence = segment.TCPSequence + 1
	}
	if !direction.initialized {
		direction.initialized = true
		direction.cursor = sequence
	}
	if segment.FIN && !direction.finSet {
		direction.finSet = true
		direction.finSequence = sequence + uint32(len(segment.Data))
		direction.finPacket = segment.PacketSequence
	}
	if flow.disabled {
		direction.cursor = sequence + uint32(len(segment.Data))
		if segment.FIN {
			direction.closed = true
		}
		if direction.closed && flow.directions[1-segment.Direction].closed {
			r.removeConnectionLocked(segment.ConnectionID)
		}
		return nil
	}
	if flow.upgraded {
		direction.cursor = sequence + uint32(len(segment.Data))
		if segment.FIN {
			direction.closed = true
		}
		if direction.closed && flow.directions[1-segment.Direction].closed {
			r.removeConnectionLocked(segment.ConnectionID)
		}
		return nil
	}
	if len(segment.Data) > 0 {
		if !r.insertSegment(flow, direction, sequence, segment.Data, segment.PacketSequence) {
			r.disableConnection(flow)
			return nil
		}
	}
	messages := r.processDirection(flow, segment.Direction, segment.PacketTimestamp)
	if flow.legacy && segment.Direction == DirectionClientToServer {
		flow.nextSequence = direction.cursor
		flow.finSet = direction.finSet
		flow.finSequence = direction.finSequence
	}
	if direction.closed && flow.directions[1-segment.Direction].closed {
		r.removeConnectionLocked(segment.ConnectionID)
	}
	return messages
}

func (r *Reassembler) createConnectionLocked(id uint64, now time.Time, legacy bool) *flowState {
	if r.maxConnections <= 0 || len(r.flows) >= r.maxConnections {
		r.budget.ReportLimit("connections")
		return nil
	}
	flow := &flowState{
		pending: make(map[uint32][]byte), legacy: legacy,
		dnsQueries: make(map[uint16][]dnsRequestContext), lastSeen: now,
	}
	for i := range flow.directions {
		flow.directions[i] = &streamState{
			pending:          make(map[uint32]pendingSegment),
			pendingEnds:      make(map[uint32]uint32),
			detectionPackets: make(map[uint64]struct{}),
			dnsPackets:       make(map[uint64]struct{}),
		}
	}
	entry := &expiryEntry{connectionID: id, deadline: now.Add(reassemblyIdleTime)}
	flow.expiry = entry
	heap.Push(&r.expiry, entry)
	r.flows[id] = flow
	return flow
}

func (r *Reassembler) touchConnectionLocked(flow *flowState, now time.Time) {
	flow.lastSeen = now
	flow.expiry.deadline = now.Add(reassemblyIdleTime)
	heap.Fix(&r.expiry, flow.expiry.index)
}

func (r *Reassembler) expireIdle(now time.Time) {
	for len(r.expiry) > 0 && !now.Before(r.expiry[0].deadline) {
		r.removeConnectionLocked(r.expiry[0].connectionID)
	}
}

func (r *Reassembler) reserve(flow *flowState, count int) bool {
	if count < 0 || r.perFlow < 0 || r.global < 0 {
		return false
	}
	if count > r.perFlow-flow.buffered {
		r.budget.ReportLimit("flow")
		return false
	}
	if count > r.global-r.used {
		r.budget.ReportLimit("memory")
		return false
	}
	if !r.budget.Reserve(count) {
		return false
	}
	flow.buffered += count
	r.used += count
	return true
}

func (r *Reassembler) release(flow *flowState, count int) {
	if count < 0 {
		return
	}
	flow.buffered -= count
	r.used -= count
	r.budget.Release(count)
}

func (r *Reassembler) reserveMetadata(flow *flowState, count int) bool {
	if flow.legacy {
		return true
	}
	return r.reserve(flow, count)
}

func (r *Reassembler) releaseMetadata(flow *flowState, count int) {
	if !flow.legacy {
		r.release(flow, count)
	}
}

func (r *Reassembler) addPacket(flow *flowState, set map[uint64]struct{}, packet uint64) bool {
	if _, exists := set[packet]; exists {
		return true
	}
	if !r.reserveMetadata(flow, packetProvenanceBytes) {
		return false
	}
	set[packet] = struct{}{}
	return true
}

func (r *Reassembler) releasePacketSet(flow *flowState, set map[uint64]struct{}) {
	r.releaseMetadata(flow, len(set)*packetProvenanceBytes)
}

func (r *Reassembler) insertSegment(flow *flowState, direction *streamState, sequence uint32, data []byte, packetSequence uint64) bool {
	relative := int64(int32(sequence - direction.cursor))
	if relative < 0 {
		skip := -relative
		if skip >= int64(len(data)) {
			return true
		}
		data = data[skip:]
		relative = 0
	}
	type interval struct{ start, end int64 }
	end := relative + int64(len(data))
	existing := make([]interval, 0, len(direction.pending))
	for start, part := range direction.pending {
		startRelative := int64(int32(start - direction.cursor))
		existing = append(existing, interval{startRelative, startRelative + int64(len(part.data))})
	}
	sort.Slice(existing, func(i, j int) bool {
		if existing[i].start == existing[j].start {
			return existing[i].end < existing[j].end
		}
		return existing[i].start < existing[j].start
	})
	intervals := make([]interval, 0, len(existing)+1)
	uncoveredStart := relative
	for _, covered := range existing {
		if covered.end <= uncoveredStart {
			continue
		}
		if covered.start >= end {
			break
		}
		if uncoveredStart < covered.start {
			intervals = append(intervals, interval{uncoveredStart, min(covered.start, end)})
		}
		if covered.end > uncoveredStart {
			uncoveredStart = covered.end
		}
		if uncoveredStart >= end {
			break
		}
	}
	if uncoveredStart < end {
		intervals = append(intervals, interval{uncoveredStart, end})
	}
	for _, part := range intervals {
		offset := int(part.start - relative)
		length := int(part.end - part.start)
		if length == 0 {
			continue
		}
		start := direction.cursor + uint32(part.start)
		copyOfData := append([]byte(nil), data[offset:offset+length]...)
		if !r.storePending(flow, direction, start, copyOfData, []uint64{packetSequence}) {
			return false
		}
	}
	return true
}

func pendingEntryCharge(part pendingSegment) int {
	extraSpans := max(0, len(part.spans)-1)
	return len(part.data) + pendingEntryBytes + len(part.packetSequences)*packetProvenanceBytes + extraSpans*detectionRangeBytes
}

func (r *Reassembler) reservePending(flow *flowState, part pendingSegment) bool {
	if !r.reserve(flow, len(part.data)) {
		return false
	}
	if !r.reserveMetadata(flow, pendingEntryCharge(part)-len(part.data)) {
		r.release(flow, len(part.data))
		return false
	}
	return true
}

func (r *Reassembler) releasePending(flow *flowState, part pendingSegment) {
	r.release(flow, len(part.data))
	r.releaseMetadata(flow, pendingEntryCharge(part)-len(part.data))
}

func (r *Reassembler) storePending(flow *flowState, direction *streamState, start uint32, data []byte, packets []uint64) bool {
	end := start + uint32(len(data))
	var left, right *pendingSegment
	leftStart, hasLeft := direction.pendingEnds[start]
	if hasLeft {
		part := direction.pending[leftStart]
		left = &part
	}
	if part, exists := direction.pending[end]; exists {
		right = &part
	}
	combined := pendingSegment{data: data, packetSequences: packets, spans: []packetSpan{{start: 0, end: len(data), packetSequences: packets}}}
	if left != nil || right != nil {
		length := len(data)
		if left != nil {
			length += len(left.data)
		}
		if right != nil {
			length += len(right.data)
		}
		combined.data = make([]byte, 0, length)
		uniquePackets := make(map[uint64]struct{})
		if left != nil {
			combined.data = append(combined.data, left.data...)
			for _, packet := range left.packetSequences {
				uniquePackets[packet] = struct{}{}
			}
		}
		combined.data = append(combined.data, data...)
		for _, packet := range packets {
			uniquePackets[packet] = struct{}{}
		}
		if right != nil {
			combined.data = append(combined.data, right.data...)
			for _, packet := range right.packetSequences {
				uniquePackets[packet] = struct{}{}
			}
		}
		combined.packetSequences = sortedPacketSet(uniquePackets)
		combined.spans = nil
		offset := 0
		appendSpans := func(spans []packetSpan) {
			for _, span := range spans {
				span.start += offset
				span.end += offset
				combined.spans = append(combined.spans, span)
			}
		}
		if left != nil {
			appendSpans(left.spans)
			offset += len(left.data)
		}
		appendSpans([]packetSpan{{start: 0, end: len(data), packetSequences: packets}})
		offset += len(data)
		if right != nil {
			appendSpans(right.spans)
		}
		if left != nil {
			r.releasePending(flow, *left)
			delete(direction.pending, leftStart)
			delete(direction.pendingEnds, leftStart+uint32(len(left.data)))
			delete(flow.pending, leftStart)
		}
		if right != nil {
			r.releasePending(flow, *right)
			delete(direction.pending, end)
			delete(direction.pendingEnds, end+uint32(len(right.data)))
			delete(flow.pending, end)
		}
	}
	if !r.reservePending(flow, combined) {
		return false
	}
	storeStart := start
	if left != nil {
		storeStart = leftStart
	}
	direction.pending[storeStart] = combined
	direction.pendingEnds[storeStart+uint32(len(combined.data))] = storeStart
	if flow.legacy {
		flow.pending[storeStart] = combined.data
	}
	return true
}

func (r *Reassembler) drainPending(flow *flowState, direction *streamState) []pendingSegment {
	var ready []pendingSegment
	for {
		part, exists := direction.pending[direction.cursor]
		if !exists {
			break
		}
		delete(direction.pending, direction.cursor)
		delete(direction.pendingEnds, direction.cursor+uint32(len(part.data)))
		delete(flow.pending, direction.cursor)
		direction.cursor += uint32(len(part.data))
		r.releasePending(flow, part)
		if len(part.spans) <= 1 {
			ready = append(ready, part)
			continue
		}
		for _, span := range part.spans {
			ready = append(ready, pendingSegment{data: part.data[span.start:span.end], packetSequences: span.packetSequences})
		}
	}
	return ready
}

func (r *Reassembler) processDirection(flow *flowState, directionIndex Direction, timestamp time.Time) []ApplicationMessage {
	direction := flow.directions[directionIndex]
	ready := r.drainPending(flow, direction)
	finReached := direction.finSet && direction.cursor == direction.finSequence && len(direction.pending) == 0
	var messages []ApplicationMessage
	for _, part := range ready {
		if flow.disabled || flow.upgraded || direction.closed {
			break
		}
		if flow.protocol == protocolUnknown {
			kind := r.feedDetection(flow, direction, part, timestamp)
			if kind == protocolUnknown {
				continue
			}
			if kind == protocolNoMatch {
				r.disableConnection(flow)
				break
			}
			flow.protocol = kind
			for i, other := range flow.directions {
				if len(other.detection) > 0 {
					messages = append(messages, r.activateParser(flow, Direction(i), other)...)
				}
			}
			continue
		}
		messages = append(messages, r.feedParser(flow, directionIndex, direction, part.data, part.packetSequences, timestamp)...)
	}
	if flow.disabled {
		return messages
	}
	if finReached && !direction.closed {
		incomplete := false
		if flow.protocol == protocolHTTP1 && direction.http != nil {
			var incompleteRequest *httpRequestContext
			if direction.http.current != nil && direction.http.current.request != nil {
				incompleteRequest = direction.http.current.context
			}
			event, hadIncomplete, err := direction.http.finish(r, flow)
			if hadIncomplete {
				r.cancelHTTPRequest(flow, incompleteRequest)
			}
			if err == nil && event != nil {
				messages = append(messages, r.completeHTTP(flow, directionIndex, event)...)
			}
			incomplete = hadIncomplete
		} else if flow.protocol == protocolDNS {
			incomplete = r.finishDNSStream(flow, direction)
		} else {
			r.releaseDirection(flow, direction)
		}
		if !incomplete && len(messages) > 0 {
			messages[len(messages)-1].PacketSequences = addPacketSequence(messages[len(messages)-1].PacketSequences, direction.finPacket)
		}
		direction.closed = true
		r.releaseDirection(flow, direction)
	}
	return messages
}

func (r *Reassembler) feedDetection(flow *flowState, direction *streamState, part pendingSegment, timestamp time.Time) protocolKind {
	if !r.reserve(flow, len(part.data)) {
		r.disableConnection(flow)
		return protocolNoMatch
	}
	start := len(direction.detection)
	if start == 0 {
		direction.detectTimestamp = timestamp
	}
	direction.detection = append(direction.detection, part.data...)
	if !r.reserveMetadata(flow, detectionRangeBytes) {
		r.disableConnection(flow)
		return protocolNoMatch
	}
	direction.detectionRanges = append(direction.detectionRanges, packetSpan{start: start, end: len(direction.detection), packetSequences: part.packetSequences})
	for _, packet := range part.packetSequences {
		if !r.addPacket(flow, direction.detectionPackets, packet) {
			r.disableConnection(flow)
			return protocolNoMatch
		}
	}
	for direction.detectScanned < len(direction.detection) {
		index := direction.detectScanned
		b := direction.detection[index]
		if !direction.methodDone {
			if b == ' ' {
				if index == 0 {
					direction.methodInvalid = true
				}
				direction.methodDone = true
			} else if !validHTTPTokenByte(b) {
				direction.methodInvalid = true
			}
		}
		if index < 9 {
			if index == 7 {
				if b != '0' && b != '1' {
					direction.responseInvalid = true
				}
			} else {
				expected := byte(' ')
				switch index {
				case 0, 1, 2, 3:
					expected = "HTTP"[index]
				case 4:
					expected = '/'
				case 5, 6:
					expected = "1."[index-5]
				case 8:
					expected = ' '
				}
				if b != expected {
					direction.responseInvalid = true
				}
			}
		}
		if b == '\n' && !direction.firstLineDone {
			direction.firstLineDone = true
			direction.firstLineEnd = index + 1
		}
		direction.detectScanned++
	}
	if !direction.responseInvalid && len(direction.detection) >= 9 && validHTTP1ResponsePrefix(direction.detection[:9]) {
		return protocolHTTP1
	}
	if direction.firstLineDone && !direction.methodInvalid {
		if validHTTP1RequestLine(direction.detection[:direction.firstLineEnd]) {
			return protocolHTTP1
		}
		direction.methodInvalid = true
	}

	data := direction.detection
	if len(data) >= 2 {
		expected := int(binary.BigEndian.Uint16(data[:2]))
		if expected < 12 {
			direction.dnsInvalid = true
		}
		if len(data) >= 14 && !dnsHeaderPlausible(data[2:14], expected) {
			direction.dnsInvalid = true
		}
		if !direction.dnsInvalid && len(data) >= expected+2 {
			if _, err := ParseDNS(data[:expected+2], true); err != nil {
				direction.dnsInvalid = true
			} else {
				return protocolDNS
			}
		}
	}
	if direction.methodInvalid && direction.responseInvalid && direction.dnsInvalid {
		return protocolNoMatch
	}
	return protocolUnknown
}

func (r *Reassembler) activateParser(flow *flowState, directionIndex Direction, direction *streamState) []ApplicationMessage {
	data := direction.detection
	ranges := direction.detectionRanges
	timestamp := direction.detectTimestamp
	r.release(flow, len(data))
	r.releaseMetadata(flow, len(ranges)*detectionRangeBytes)
	r.releasePacketSet(flow, direction.detectionPackets)
	direction.detection = nil
	direction.detectTimestamp = time.Time{}
	direction.detectionRanges = nil
	direction.detectionPackets = make(map[uint64]struct{})
	var messages []ApplicationMessage
	for _, span := range ranges {
		messages = append(messages, r.feedParser(flow, directionIndex, direction, data[span.start:span.end], span.packetSequences, timestamp)...)
		if flow.disabled {
			break
		}
	}
	return messages
}

func (r *Reassembler) feedParser(flow *flowState, directionIndex Direction, direction *streamState, data []byte, packets []uint64, timestamp time.Time) []ApplicationMessage {
	if len(data) == 0 || flow.disabled || flow.upgraded {
		return nil
	}
	switch flow.protocol {
	case protocolHTTP1:
		if direction.http == nil {
			direction.http = newHTTPMessageParser(directionIndex == DirectionServerToClient, flow.legacy)
		}
		parser := direction.http
		parser.hint = func() *httpRequestContext { return r.httpHint(flow) }
		messages := []ApplicationMessage{}
		parser.onRequest = func(context *httpRequestContext) {
			r.registerHTTPRequest(flow, context)
			if flow.disabled {
				parser.stopped = true
			}
		}
		parser.onEvent = func(event *httpEvent) {
			messages = append(messages, r.completeHTTP(flow, directionIndex, event)...)
			if flow.disabled || flow.upgraded {
				parser.stopped = true
			}
		}
		defer func() {
			parser.onEvent = nil
			parser.onRequest = nil
			parser.hint = nil
		}()
		events, err := parser.feed(r, flow, data, packets, r.httpHint(flow), timestamp)
		if err != nil {
			r.disableConnection(flow)
			return messages
		}
		for _, event := range events {
			messages = append(messages, r.completeHTTP(flow, directionIndex, event)...)
		}
		return messages
	case protocolDNS:
		events, err := r.feedDNSStream(flow, direction, data, packets, timestamp)
		messages := make([]ApplicationMessage, 0, len(events))
		for i, event := range events {
			if flow.disabled {
				for _, remaining := range events[i:] {
					r.releasePacketSet(flow, remaining.packets)
				}
				break
			}
			packets := sortedPacketSet(event.packets)
			r.releasePacketSet(flow, event.packets)
			messages = append(messages, r.completeDNSAt(flow, directionIndex, event.message, event.id, event.response, event.question, packets, event.timestamp)...)
		}
		if err != nil {
			r.disableConnection(flow)
		}
		return messages
	}
	return nil
}

func validHTTPTokenByte(b byte) bool {
	if b <= 32 || b >= 127 {
		return false
	}
	return !strings.ContainsRune("()<>@,;:\\\"/[]?={}", rune(b))
}

func validHTTP1ResponsePrefix(prefix []byte) bool {
	return len(prefix) == 9 && string(prefix[:7]) == "HTTP/1." && (prefix[7] == '0' || prefix[7] == '1') && prefix[8] == ' '
}

func validHTTP1RequestLine(line []byte) bool {
	text := strings.TrimSuffix(string(line), "\n")
	text = strings.TrimSuffix(text, "\r")
	parts := strings.Split(text, " ")
	if len(parts) != 3 || parts[0] == "" || parts[1] == "" || (parts[2] != "HTTP/1.0" && parts[2] != "HTTP/1.1") {
		return false
	}
	for i := 0; i < len(parts[0]); i++ {
		if !validHTTPTokenByte(parts[0][i]) {
			return false
		}
	}
	for i := 0; i < len(parts[1]); i++ {
		if parts[1][i] <= 32 || parts[1][i] == 127 {
			return false
		}
	}
	return true
}

func dnsHeaderPlausible(header []byte, payloadLength int) bool {
	if len(header) != 12 || payloadLength < 12 {
		return false
	}
	questions := uint64(binary.BigEndian.Uint16(header[4:6]))
	answers := uint64(binary.BigEndian.Uint16(header[6:8]))
	authorities := uint64(binary.BigEndian.Uint16(header[8:10]))
	additionals := uint64(binary.BigEndian.Uint16(header[10:12]))
	if questions+answers+authorities+additionals == 0 {
		return header[2]&0x80 != 0
	}
	if header[2]&0x80 == 0 && header[3]&0x0f != 0 {
		return false
	}
	minimum := questions*5 + (answers+authorities+additionals)*11
	return minimum <= uint64(payloadLength-12)
}

func (r *Reassembler) releaseDirection(flow *flowState, direction *streamState) {
	for _, part := range direction.pending {
		r.releasePending(flow, part)
	}
	direction.pending = make(map[uint32]pendingSegment)
	direction.pendingEnds = make(map[uint32]uint32)
	flow.pending = make(map[uint32][]byte)
	r.release(flow, len(direction.detection))
	r.releaseMetadata(flow, len(direction.detectionRanges)*detectionRangeBytes)
	r.releasePacketSet(flow, direction.detectionPackets)
	direction.detection = nil
	direction.detectTimestamp = time.Time{}
	direction.detectionRanges = nil
	direction.detectionPackets = make(map[uint64]struct{})
	if direction.http != nil {
		direction.http.release(r, flow)
		direction.http = nil
	}
	r.release(flow, len(direction.dnsPayload))
	r.releasePacketSet(flow, direction.dnsPackets)
	direction.dnsPayload = nil
	direction.dnsPrefixBytes = 0
	direction.dnsExpected = 0
	direction.dnsPackets = make(map[uint64]struct{})
}

func (r *Reassembler) disableConnection(flow *flowState) {
	for _, direction := range flow.directions {
		r.releaseDirection(flow, direction)
	}
	for _, request := range flow.httpRequests {
		if request.charged {
			r.release(flow, request.chargedBytes)
		}
	}
	flow.httpRequests = nil
	flow.httpDropped = 0
	for id, queue := range flow.dnsQueries {
		for i := range queue {
			if queue[i].charged {
				r.release(flow, queue[i].chargedBytes)
			}
		}
		delete(flow.dnsQueries, id)
	}
	flow.protocol = protocolNoMatch
	flow.disabled = true
}

func (r *Reassembler) switchToOpaque(flow *flowState) {
	r.disableConnection(flow)
	flow.disabled = false
	flow.upgraded = true
}

func (r *Reassembler) removeConnectionLocked(id uint64) {
	flow := r.flows[id]
	if flow == nil {
		return
	}
	r.disableConnection(flow)
	if flow.expiry != nil && flow.expiry.index >= 0 {
		heap.Remove(&r.expiry, flow.expiry.index)
	}
	delete(r.flows, id)
}

func (r *Reassembler) completeHTTP(flow *flowState, direction Direction, event *httpEvent) []ApplicationMessage {
	message, requestContext := event.message()
	message.Timestamp = event.timestamp
	if event.response != nil && event.previous != nil && !event.previous.timestamp.IsZero() && event.timestamp.After(event.previous.timestamp) {
		message.Latency = event.timestamp.Sub(event.previous.timestamp)
	}
	messageID := uint64(0)
	if event.request != nil {
		messageID = requestContext.messageID
		if messageID == 0 {
			r.registerHTTPRequest(flow, requestContext)
			messageID = requestContext.messageID
		}
	} else {
		flow.nextMessageID++
		messageID = flow.nextMessageID
	}
	message.PacketSequences = sortedPacketSet(event.packets)
	r.releasePacketSet(flow, event.packets)
	previous := event.previous
	message = annotateMessage(message, flow.expiry.connectionID, messageID, previous, nil)
	if event.response != nil && (event.response.StatusCode < 100 || event.response.StatusCode >= 200 || event.response.StatusCode == 101) {
		r.finishHTTPResponse(flow, previous)
	}
	if event.upgraded {
		r.switchToOpaque(flow)
	}
	_ = direction
	return []ApplicationMessage{message}
}

func (r *Reassembler) registerHTTPRequest(flow *flowState, request *httpRequestContext) {
	flow.nextMessageID++
	request.messageID = flow.nextMessageID
	r.enqueueHTTP(flow, request)
}

func (r *Reassembler) cancelHTTPRequest(flow *flowState, request *httpRequestContext) {
	if request == nil {
		return
	}
	for i, queued := range flow.httpRequests {
		if queued != request {
			continue
		}
		removed := *queued
		flow.httpRequests = append(flow.httpRequests[:i], flow.httpRequests[i+1:]...)
		if removed.charged {
			r.release(flow, removed.chargedBytes)
		}
		return
	}
}

func (r *Reassembler) httpHint(flow *flowState) *httpRequestContext {
	if flow.httpDropped > 0 || len(flow.httpRequests) == 0 {
		return nil
	}
	return flow.httpRequests[0]
}

func (r *Reassembler) enqueueHTTP(flow *flowState, request *httpRequestContext) {
	cost := correlationEntryBytes + len(request.method) + len(request.target) + len(request.redactedTarget)
	request.chargedBytes = cost
	if r.maxHTTPRequests <= 0 || len(flow.httpRequests) >= r.maxHTTPRequests {
		r.budget.ReportLimit("flow")
		r.disableConnection(flow)
		return
	}
	request.charged = !flow.legacy
	if request.charged && !r.reserve(flow, cost) {
		r.disableConnection(flow)
		return
	}
	flow.httpRequests = append(flow.httpRequests, request)
}

func (r *Reassembler) finishHTTPResponse(flow *flowState, previous *httpRequestContext) {
	if previous == nil {
		if flow.httpDropped > 0 {
			flow.httpDropped--
		}
		return
	}
	if len(flow.httpRequests) > 0 && flow.httpRequests[0] == previous {
		flow.httpRequests = flow.httpRequests[1:]
		if previous.charged {
			r.release(flow, previous.chargedBytes)
		}
	}
}

func (r *Reassembler) AcceptDNSDatagram(connectionID uint64, direction Direction, packetSequence uint64, data []byte) []ApplicationMessage {
	return r.AcceptDNSDatagramAt(connectionID, direction, packetSequence, data, time.Time{})
}

func (r *Reassembler) AcceptDNSDatagramAt(connectionID uint64, direction Direction, packetSequence uint64, data []byte, timestamp time.Time) []ApplicationMessage {
	message, event, err := parseDNSMessage(data, false)
	if err != nil || direction > DirectionServerToClient {
		return nil
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	now := r.now()
	r.expireIdle(now)
	flow := r.flows[connectionID]
	if flow == nil {
		flow = r.createConnectionLocked(connectionID, now, false)
		if flow == nil {
			return nil
		}
	}
	r.touchConnectionLocked(flow, now)
	flow.lastPacketSequence = packetSequence
	if flow.disabled || flow.protocol == protocolHTTP1 {
		return nil
	}
	flow.protocol = protocolDNS
	message.PacketSequences = []uint64{packetSequence}
	return r.completeDNSAt(flow, direction, message, event.id, event.response, event.question, message.PacketSequences, timestamp)
}

type dnsStreamEvent struct {
	message   ApplicationMessage
	id        uint16
	response  bool
	question  string
	packets   map[uint64]struct{}
	timestamp time.Time
}

func (r *Reassembler) feedDNSStream(flow *flowState, direction *streamState, data []byte, packets []uint64, timestamp time.Time) ([]dnsStreamEvent, error) {
	var events []dnsStreamEvent
	for len(data) > 0 {
		for _, packet := range packets {
			if !r.addPacket(flow, direction.dnsPackets, packet) {
				return events, fmt.Errorf("DNS packet provenance budget exceeded")
			}
		}
		if direction.dnsExpected == 0 {
			need := 2 - direction.dnsPrefixBytes
			if need > len(data) {
				need = len(data)
			}
			copy(direction.dnsPrefix[direction.dnsPrefixBytes:], data[:need])
			direction.dnsPrefixBytes += need
			data = data[need:]
			if direction.dnsPrefixBytes < 2 {
				continue
			}
			direction.dnsExpected = int(binary.BigEndian.Uint16(direction.dnsPrefix[:]))
			if direction.dnsExpected < 12 {
				return events, fmt.Errorf("invalid TCP DNS length %d", direction.dnsExpected)
			}
		}
		need := direction.dnsExpected - len(direction.dnsPayload)
		if need > len(data) {
			need = len(data)
		}
		if !r.reserve(flow, need) {
			return events, fmt.Errorf("DNS buffering budget exceeded")
		}
		direction.dnsPayload = append(direction.dnsPayload, data[:need]...)
		data = data[need:]
		if len(direction.dnsPayload) < direction.dnsExpected {
			continue
		}
		wire := make([]byte, 2+direction.dnsExpected)
		copy(wire, direction.dnsPrefix[:])
		copy(wire[2:], direction.dnsPayload)
		message, event, err := parseDNSMessage(wire, true)
		if err != nil {
			return events, err
		}
		events = append(events, dnsStreamEvent{message: message, id: event.id, response: event.response, question: event.question, packets: direction.dnsPackets, timestamp: timestamp})
		r.release(flow, len(direction.dnsPayload))
		direction.dnsPayload = nil
		direction.dnsPrefixBytes = 0
		direction.dnsExpected = 0
		direction.dnsPackets = make(map[uint64]struct{})
	}
	return events, nil
}

func (r *Reassembler) finishDNSStream(flow *flowState, direction *streamState) bool {
	incomplete := direction.dnsPrefixBytes > 0 || len(direction.dnsPayload) > 0
	r.release(flow, len(direction.dnsPayload))
	r.releasePacketSet(flow, direction.dnsPackets)
	direction.dnsPayload = nil
	direction.dnsPrefixBytes = 0
	direction.dnsExpected = 0
	direction.dnsPackets = make(map[uint64]struct{})
	return incomplete
}

func (r *Reassembler) completeDNS(flow *flowState, direction Direction, message ApplicationMessage, id uint16, response bool, question string, packets []uint64) []ApplicationMessage {
	return r.completeDNSAt(flow, direction, message, id, response, question, packets, time.Time{})
}

func (r *Reassembler) completeDNSAt(flow *flowState, direction Direction, message ApplicationMessage, id uint16, response bool, question string, packets []uint64, timestamp time.Time) []ApplicationMessage {
	if flow.disabled {
		return nil
	}
	flow.nextMessageID++
	messageID := flow.nextMessageID
	message.Timestamp = timestamp
	message.PacketSequences = sortedPacketSetFromSlice(packets)
	var request *dnsRequestContext
	if response {
		queue := flow.dnsQueries[id]
		for i := range queue {
			if flow.legacy || queue[i].direction != direction {
				matched := queue[i]
				request = &matched
				queue = append(queue[:i], queue[i+1:]...)
				break
			}
		}
		if len(queue) == 0 {
			delete(flow.dnsQueries, id)
		} else {
			flow.dnsQueries[id] = queue
		}
	}
	if request != nil && !request.timestamp.IsZero() && timestamp.After(request.timestamp) {
		message.Latency = timestamp.Sub(request.timestamp)
	}
	message = annotateMessage(message, flow.expiry.connectionID, messageID, nil, request)
	if request != nil && request.charged {
		r.release(flow, request.chargedBytes)
	}
	if !response {
		r.enqueueDNS(flow, dnsRequestContext{id: id, messageID: messageID, question: question, direction: direction, charged: !flow.legacy, timestamp: timestamp})
	}
	return []ApplicationMessage{message}
}

func (r *Reassembler) enqueueDNS(flow *flowState, request dnsRequestContext) {
	if flow.disabled {
		return
	}
	request.chargedBytes = correlationEntryBytes + len(request.question)
	if r.maxDNSQueries <= 0 || r.dnsQueryCount(flow) >= r.maxDNSQueries {
		r.budget.ReportLimit("flow")
		r.disableConnection(flow)
		return
	}
	if request.charged && !r.reserve(flow, request.chargedBytes) {
		r.disableConnection(flow)
		return
	}
	flow.dnsQueries[request.id] = append(flow.dnsQueries[request.id], request)
}

func (r *Reassembler) dnsQueryCount(flow *flowState) int {
	count := 0
	for _, queue := range flow.dnsQueries {
		count += len(queue)
	}
	return count
}

func annotateMessage(message ApplicationMessage, flowID, messageID uint64, request *httpRequestContext, dnsRequest *dnsRequestContext) ApplicationMessage {
	message.FullDetailsJSON = addMessageIdentity(message.FullDetailsJSON, flowID, messageID, request, dnsRequest)
	message.RedactedDetailsJSON = addMessageIdentity(message.RedactedDetailsJSON, flowID, messageID, request, dnsRequest)
	return message
}

func addMessageIdentity(data []byte, flowID, messageID uint64, request *httpRequestContext, dnsRequest *dnsRequestContext) []byte {
	var details map[string]any
	if err := json.Unmarshal(data, &details); err != nil {
		return data
	}
	details["flow_id"] = flowID
	details["message_id"] = messageID
	if request != nil && request.messageID != 0 {
		details["request_message_id"] = request.messageID
	}
	if dnsRequest != nil && dnsRequest.messageID != 0 {
		details["request_message_id"] = dnsRequest.messageID
		details["request"] = map[string]any{"query": dnsRequest.question}
	}
	encoded, err := json.Marshal(details)
	if err != nil {
		return data
	}
	return encoded
}

func sortedPacketSet(set map[uint64]struct{}) []uint64 {
	packets := make([]uint64, 0, len(set))
	for packet := range set {
		packets = append(packets, packet)
	}
	sort.Slice(packets, func(i, j int) bool { return packets[i] < packets[j] })
	return packets
}

func sortedPacketSetFromSlice(packets []uint64) []uint64 {
	set := make(map[uint64]struct{}, len(packets))
	for _, packet := range packets {
		set[packet] = struct{}{}
	}
	return sortedPacketSet(set)
}

func addPacketSequence(packets []uint64, packet uint64) []uint64 {
	for _, existing := range packets {
		if existing == packet {
			return packets
		}
	}
	packets = append(packets, packet)
	sort.Slice(packets, func(i, j int) bool { return packets[i] < packets[j] })
	return packets
}
