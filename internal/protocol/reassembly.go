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
	defaultMaxHTTPRequests = 128
	defaultMaxDNSQueries   = 256
)

type Direction uint8

const (
	DirectionClientToServer Direction = 0
	DirectionServerToClient Direction = 1
)

type Segment struct {
	ConnectionID   uint64
	Direction      Direction
	TCPSequence    uint32
	SYN, FIN, RST  bool
	PacketSequence uint64
	Data           []byte
}

type ApplicationMessage struct {
	Protocol            string
	Summary             string
	RedactedDetailsJSON []byte
	FullDetailsJSON     []byte
	PacketSequences     []uint64
}

type packetSpan struct {
	start, end      int
	packetSequences []uint64
}

type pendingSegment struct {
	data           []byte
	packetSequence uint64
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
	finSet      bool
	finSequence uint32
	finPacket   uint64

	detection        []byte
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
}

func NewReassembler(perFlow, global int) *Reassembler {
	return &Reassembler{
		perFlow: perFlow, global: global, flows: make(map[uint64]*flowState),
		now: time.Now, maxConnections: DefaultConnectionLimit,
		maxHTTPRequests: defaultMaxHTTPRequests, maxDNSQueries: defaultMaxDNSQueries,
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
	r.touchConnectionLocked(flow, now)
	flow.lastPacketSequence = segment.PacketSequence
	if flow.disabled {
		return nil
	}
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
	if len(segment.Data) > 0 {
		if !r.insertSegment(flow, direction, sequence, segment.Data, segment.PacketSequence) {
			r.disableConnection(flow)
			return nil
		}
	}
	messages := r.processDirection(flow, segment.Direction)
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
		return nil
	}
	flow := &flowState{
		pending: make(map[uint32][]byte), legacy: legacy,
		dnsQueries: make(map[uint16][]dnsRequestContext), lastSeen: now,
	}
	for i := range flow.directions {
		flow.directions[i] = &streamState{
			pending:          make(map[uint32]pendingSegment),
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
	if count < 0 || r.perFlow < 0 || r.global < 0 || count > r.perFlow-flow.buffered || count > r.global-r.used {
		return false
	}
	flow.buffered += count
	r.used += count
	return true
}

func (r *Reassembler) release(flow *flowState, count int) {
	flow.buffered -= count
	r.used -= count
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
	intervals := []interval{{relative, relative + int64(len(data))}}
	for start, existing := range direction.pending {
		existingStart := int64(int32(start - direction.cursor))
		existingEnd := existingStart + int64(len(existing.data))
		var uncovered []interval
		for _, part := range intervals {
			if existingEnd <= part.start || existingStart >= part.end {
				uncovered = append(uncovered, part)
				continue
			}
			if part.start < existingStart {
				uncovered = append(uncovered, interval{part.start, existingStart})
			}
			if existingEnd < part.end {
				uncovered = append(uncovered, interval{existingEnd, part.end})
			}
		}
		intervals = uncovered
		if len(intervals) == 0 {
			break
		}
	}
	for _, part := range intervals {
		offset := int(part.start - relative)
		length := int(part.end - part.start)
		if length == 0 {
			continue
		}
		if !r.reserve(flow, length) {
			return false
		}
		start := direction.cursor + uint32(part.start)
		copyOfData := append([]byte(nil), data[offset:offset+length]...)
		direction.pending[start] = pendingSegment{data: copyOfData, packetSequence: packetSequence}
		if flow.legacy {
			flow.pending[start] = copyOfData
		}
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
		delete(flow.pending, direction.cursor)
		direction.cursor += uint32(len(part.data))
		r.release(flow, len(part.data))
		ready = append(ready, part)
	}
	return ready
}

func (r *Reassembler) processDirection(flow *flowState, directionIndex Direction) []ApplicationMessage {
	direction := flow.directions[directionIndex]
	ready := r.drainPending(flow, direction)
	finReached := direction.finSet && direction.cursor == direction.finSequence && len(direction.pending) == 0
	var messages []ApplicationMessage
	for _, part := range ready {
		if flow.disabled || direction.closed {
			break
		}
		if flow.protocol == protocolUnknown {
			kind := r.feedDetection(flow, direction, part)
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
		messages = append(messages, r.feedParser(flow, directionIndex, direction, part.data, []uint64{part.packetSequence})...)
	}
	if flow.disabled {
		return messages
	}
	if finReached && !direction.closed {
		incomplete := false
		if flow.protocol == protocolHTTP1 && direction.http != nil {
			event, hadIncomplete, err := direction.http.finish(r, flow)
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

func (r *Reassembler) feedDetection(flow *flowState, direction *streamState, part pendingSegment) protocolKind {
	if !r.reserve(flow, len(part.data)) {
		r.disableConnection(flow)
		return protocolNoMatch
	}
	start := len(direction.detection)
	direction.detection = append(direction.detection, part.data...)
	direction.detectionRanges = append(direction.detectionRanges, packetSpan{start: start, end: len(direction.detection), packetSequences: []uint64{part.packetSequence}})
	direction.detectionPackets[part.packetSequence] = struct{}{}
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
	r.release(flow, len(data))
	direction.detection = nil
	direction.detectionRanges = nil
	direction.detectionPackets = make(map[uint64]struct{})
	var messages []ApplicationMessage
	for _, span := range ranges {
		messages = append(messages, r.feedParser(flow, directionIndex, direction, data[span.start:span.end], span.packetSequences)...)
		if flow.disabled {
			break
		}
	}
	return messages
}

func (r *Reassembler) feedParser(flow *flowState, directionIndex Direction, direction *streamState, data []byte, packets []uint64) []ApplicationMessage {
	if len(data) == 0 || flow.disabled {
		return nil
	}
	switch flow.protocol {
	case protocolHTTP1:
		if direction.http == nil {
			direction.http = newHTTPMessageParser(directionIndex == DirectionServerToClient, flow.legacy)
		}
		direction.http.hint = func() *httpRequestContext { return r.httpHint(flow) }
		messages := []ApplicationMessage{}
		direction.http.onEvent = func(event *httpEvent) {
			messages = append(messages, r.completeHTTP(flow, directionIndex, event)...)
		}
		var hint *httpRequestContext
		if directionIndex == DirectionServerToClient || flow.legacy {
			hint = r.httpHint(flow)
		}
		events, err := direction.http.feed(r, flow, data, packets, hint)
		if err != nil {
			r.disableConnection(flow)
			return nil
		}
		for _, event := range events {
			messages = append(messages, r.completeHTTP(flow, directionIndex, event)...)
		}
		return messages
	case protocolDNS:
		events, err := r.feedDNSStream(flow, direction, data, packets)
		if err != nil {
			r.disableConnection(flow)
			return nil
		}
		messages := make([]ApplicationMessage, 0, len(events))
		for _, event := range events {
			messages = append(messages, r.completeDNS(flow, directionIndex, event.message, event.id, event.response, event.question, sortedPacketSet(event.packets))...)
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
		return false
	}
	if header[2]&0x80 == 0 && header[3]&0x0f != 0 {
		return false
	}
	minimum := questions*5 + (answers+authorities+additionals)*11
	return minimum <= uint64(payloadLength-12)
}

func (r *Reassembler) releaseDirection(flow *flowState, direction *streamState) {
	for start, part := range direction.pending {
		r.release(flow, len(part.data))
		delete(flow.pending, start)
	}
	direction.pending = make(map[uint32]pendingSegment)
	r.release(flow, len(direction.detection))
	direction.detection = nil
	direction.detectionRanges = nil
	direction.detectionPackets = make(map[uint64]struct{})
	if direction.http != nil {
		direction.http.release(r, flow)
		direction.http = nil
	}
	r.release(flow, len(direction.dnsPayload))
	direction.dnsPayload = nil
	direction.dnsPrefixBytes = 0
	direction.dnsExpected = 0
	direction.dnsPackets = make(map[uint64]struct{})
}

func (r *Reassembler) disableConnection(flow *flowState) {
	if flow.disabled {
		return
	}
	for _, direction := range flow.directions {
		r.releaseDirection(flow, direction)
	}
	for _, request := range flow.httpRequests {
		if request.charged {
			r.release(flow, correlationEntryBytes)
		}
	}
	flow.httpRequests = nil
	flow.httpDropped = 0
	for id, queue := range flow.dnsQueries {
		for i := range queue {
			if queue[i].charged {
				r.release(flow, correlationEntryBytes)
			}
		}
		delete(flow.dnsQueries, id)
	}
	flow.protocol = protocolNoMatch
	flow.disabled = true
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
	flow.nextMessageID++
	messageID := flow.nextMessageID
	message, requestContext := event.message()
	message.PacketSequences = sortedPacketSet(event.packets)
	previous := event.previous
	message = annotateMessage(message, flow.expiry.connectionID, messageID, previous, nil)
	if event.request != nil {
		requestContext.messageID = messageID
		r.enqueueHTTP(flow, requestContext)
	}
	if event.response != nil && (event.response.StatusCode < 100 || event.response.StatusCode >= 200 || event.response.StatusCode == 101) {
		r.finishHTTPResponse(flow, previous)
	}
	_ = direction
	return []ApplicationMessage{message}
}

func (r *Reassembler) httpHint(flow *flowState) *httpRequestContext {
	if flow.httpDropped > 0 || len(flow.httpRequests) == 0 {
		return nil
	}
	return flow.httpRequests[0]
}

func (r *Reassembler) enqueueHTTP(flow *flowState, request *httpRequestContext) {
	if r.maxHTTPRequests <= 0 {
		flow.httpDropped++
		return
	}
	for len(flow.httpRequests) >= r.maxHTTPRequests || (!flow.legacy && !r.canReserveCorrelation(flow)) {
		if len(flow.httpRequests) == 0 {
			flow.httpDropped++
			return
		}
		oldest := flow.httpRequests[0]
		flow.httpRequests = flow.httpRequests[1:]
		if oldest.charged {
			r.release(flow, correlationEntryBytes)
		}
		flow.httpDropped++
	}
	request.charged = !flow.legacy
	if request.charged {
		r.reserve(flow, correlationEntryBytes)
	}
	flow.httpRequests = append(flow.httpRequests, request)
}

func (r *Reassembler) canReserveCorrelation(flow *flowState) bool {
	return correlationEntryBytes <= r.perFlow-flow.buffered && correlationEntryBytes <= r.global-r.used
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
			r.release(flow, correlationEntryBytes)
		}
	}
}

func (r *Reassembler) AcceptDNSDatagram(connectionID uint64, direction Direction, packetSequence uint64, data []byte) []ApplicationMessage {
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
	return r.completeDNS(flow, direction, message, event.id, event.response, event.question, message.PacketSequences)
}

type dnsStreamEvent struct {
	message  ApplicationMessage
	id       uint16
	response bool
	question string
	packets  map[uint64]struct{}
}

func (r *Reassembler) feedDNSStream(flow *flowState, direction *streamState, data []byte, packets []uint64) ([]dnsStreamEvent, error) {
	var events []dnsStreamEvent
	for len(data) > 0 {
		for _, packet := range packets {
			direction.dnsPackets[packet] = struct{}{}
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
		events = append(events, dnsStreamEvent{message: message, id: event.id, response: event.response, question: event.question, packets: direction.dnsPackets})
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
	direction.dnsPayload = nil
	direction.dnsPrefixBytes = 0
	direction.dnsExpected = 0
	direction.dnsPackets = make(map[uint64]struct{})
	return incomplete
}

func (r *Reassembler) completeDNS(flow *flowState, direction Direction, message ApplicationMessage, id uint16, response bool, question string, packets []uint64) []ApplicationMessage {
	flow.nextMessageID++
	messageID := flow.nextMessageID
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
	message = annotateMessage(message, flow.expiry.connectionID, messageID, nil, request)
	if request != nil && request.charged {
		r.release(flow, correlationEntryBytes)
	}
	if !response {
		r.enqueueDNS(flow, dnsRequestContext{id: id, messageID: messageID, question: question, direction: direction, charged: !flow.legacy})
	}
	return []ApplicationMessage{message}
}

func (r *Reassembler) enqueueDNS(flow *flowState, request dnsRequestContext) {
	if r.maxDNSQueries <= 0 {
		return
	}
	for r.dnsQueryCount(flow) >= r.maxDNSQueries || (request.charged && !r.canReserveCorrelation(flow)) {
		if !r.evictOldestDNS(flow) {
			return
		}
	}
	if request.charged {
		r.reserve(flow, correlationEntryBytes)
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

func (r *Reassembler) evictOldestDNS(flow *flowState) bool {
	oldestID := uint16(0)
	oldestIndex := -1
	oldestMessage := ^uint64(0)
	for id, queue := range flow.dnsQueries {
		for i := range queue {
			if queue[i].messageID < oldestMessage {
				oldestID, oldestIndex, oldestMessage = id, i, queue[i].messageID
			}
		}
	}
	if oldestIndex < 0 {
		return false
	}
	queue := flow.dnsQueries[oldestID]
	if queue[oldestIndex].charged {
		r.release(flow, correlationEntryBytes)
	}
	queue = append(queue[:oldestIndex], queue[oldestIndex+1:]...)
	if len(queue) == 0 {
		delete(flow.dnsQueries, oldestID)
	} else {
		flow.dnsQueries[oldestID] = queue
	}
	return true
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
