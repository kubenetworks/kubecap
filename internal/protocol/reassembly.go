package protocol

import (
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"sync"
	"time"
)

const (
	// DefaultPerFlowLimit and DefaultGlobalLimit are the production buffering caps.
	DefaultPerFlowLimit = 1 << 20
	DefaultGlobalLimit  = 512 << 20
	reassemblyIdleTime  = 2 * time.Minute
)

var errIncompleteMessage = errors.New("incomplete application message")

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

type flowState struct {
	nextSequence       uint32
	pending            map[uint32][]byte
	buffered           int
	lastPacketSequence uint64
	disabled           bool

	pendingPackets map[uint32][]uint64
	stream         []byte
	streamPackets  []packetSpan
	lastSeen       time.Time
	finSequence    uint32
	finSet         bool
	nextMessageID  uint64
	httpRequests   []*httpRequestContext
	dnsQueries     map[uint16][]dnsRequestContext
}

type Reassembler struct {
	mu                    sync.Mutex
	perFlow, global, used int
	flows                 map[uint64]*flowState
	now                   func() time.Time
}

func NewReassembler(perFlow, global int) *Reassembler {
	return &Reassembler{perFlow: perFlow, global: global, flows: make(map[uint64]*flowState), now: time.Now}
}

// Accept adds one TCP segment to a flow's ordered-gap buffer. Returned message
// identities are one-based within flowID, and packet associations are sorted.
func (r *Reassembler) Accept(flowID uint64, tcpSequence uint32, data []byte, packetSequence uint64, fin bool) []ApplicationMessage {
	r.mu.Lock()
	defer r.mu.Unlock()

	now := r.now()
	r.expireIdle(now)
	flow := r.flows[flowID]
	if flow == nil {
		flow = &flowState{
			pending:        make(map[uint32][]byte),
			pendingPackets: make(map[uint32][]uint64),
			dnsQueries:     make(map[uint16][]dnsRequestContext),
		}
		r.flows[flowID] = flow
	}
	flow.lastSeen = now
	flow.lastPacketSequence = packetSequence
	if flow.disabled {
		return nil
	}
	if fin && !flow.finSet {
		flow.finSet = true
		flow.finSequence = tcpSequence + uint32(len(data))
	}
	if len(data) > 0 && !r.acceptData(flow, tcpSequence, data, packetSequence) {
		r.disableFlow(flow)
		return nil
	}

	atFIN := flow.finSet && flow.nextSequence == flow.finSequence && len(flow.pending) == 0
	messages := r.parseMessages(flowID, flow, atFIN)
	if atFIN && fin && len(data) == 0 && len(messages) > 0 {
		last := len(messages) - 1
		found := false
		for _, sequence := range messages[last].PacketSequences {
			found = found || sequence == packetSequence
		}
		if !found {
			messages[last].PacketSequences = append(messages[last].PacketSequences, packetSequence)
			sort.Slice(messages[last].PacketSequences, func(i, j int) bool {
				return messages[last].PacketSequences[i] < messages[last].PacketSequences[j]
			})
		}
	}
	if atFIN {
		delete(r.flows, flowID)
	}
	return messages
}

func (r *Reassembler) expireIdle(now time.Time) {
	for id, flow := range r.flows {
		if !now.Before(flow.lastSeen.Add(reassemblyIdleTime)) {
			r.used -= flow.buffered
			delete(r.flows, id)
		}
	}
}

func (r *Reassembler) acceptData(flow *flowState, sequence uint32, data []byte, packetSequence uint64) bool {
	relative := int64(int32(sequence - flow.nextSequence))
	if relative < 0 {
		skip := -relative
		if skip >= int64(len(data)) {
			return true
		}
		sequence += uint32(skip)
		data = data[skip:]
		relative = 0
	}
	if relative == 0 {
		if !r.canBuffer(flow, len(data)) {
			return false
		}
		r.appendStream(flow, append([]byte(nil), data...), []uint64{packetSequence})
		flow.nextSequence += uint32(len(data))
		r.drainPending(flow)
		return true
	}

	type interval struct{ start, end int64 }
	intervals := []interval{{relative, relative + int64(len(data))}}
	for start, existing := range flow.pending {
		existingStart := int64(int32(start - flow.nextSequence))
		existingEnd := existingStart + int64(len(existing))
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
	uniqueBytes := 0
	for _, part := range intervals {
		uniqueBytes += int(part.end - part.start)
	}
	if uniqueBytes == 0 {
		return true
	}
	if !r.canBuffer(flow, uniqueBytes) {
		return false
	}
	for _, part := range intervals {
		offset := int(part.start - relative)
		start := flow.nextSequence + uint32(part.start)
		length := int(part.end - part.start)
		flow.pending[start] = append([]byte(nil), data[offset:offset+length]...)
		flow.pendingPackets[start] = []uint64{packetSequence}
		flow.buffered += length
		r.used += length
	}
	return true
}

func (r *Reassembler) canBuffer(flow *flowState, count int) bool {
	return count >= 0 && r.perFlow >= 0 && r.global >= 0 &&
		count <= r.perFlow-flow.buffered && count <= r.global-r.used
}

func (r *Reassembler) drainPending(flow *flowState) {
	for {
		data, exists := flow.pending[flow.nextSequence]
		if !exists {
			return
		}
		packets := flow.pendingPackets[flow.nextSequence]
		delete(flow.pending, flow.nextSequence)
		delete(flow.pendingPackets, flow.nextSequence)
		// Moving pending bytes into the contiguous stream does not allocate new
		// buffered payload, so cancel appendStream's accounting for this transfer.
		flow.buffered -= len(data)
		r.used -= len(data)
		r.appendStream(flow, data, packets)
		flow.nextSequence += uint32(len(data))
	}
}

func (r *Reassembler) appendStream(flow *flowState, data []byte, packets []uint64) {
	if len(data) == 0 {
		return
	}
	start := len(flow.stream)
	flow.stream = append(flow.stream, data...)
	flow.streamPackets = append(flow.streamPackets, packetSpan{start: start, end: len(flow.stream), packetSequences: packets})
	flow.buffered += len(data)
	r.used += len(data)
}

func (r *Reassembler) disableFlow(flow *flowState) {
	r.used -= flow.buffered
	flow.buffered = 0
	flow.pending = make(map[uint32][]byte)
	flow.pendingPackets = make(map[uint32][]uint64)
	flow.stream = nil
	flow.streamPackets = nil
	flow.httpRequests = nil
	flow.dnsQueries = make(map[uint16][]dnsRequestContext)
	flow.disabled = true
}

type parsedApplication struct {
	message      ApplicationMessage
	consumed     int
	httpRequest  *httpRequestContext
	httpResponse *httpRequestContext
	httpStatus   int
	dns          bool
	dnsID        uint16
	dnsResponse  bool
	dnsQuestion  string
}

func (r *Reassembler) parseMessages(flowID uint64, flow *flowState, eof bool) []ApplicationMessage {
	var messages []ApplicationMessage
	for len(flow.stream) > 0 && !flow.disabled {
		parsed, err := r.parseNext(flow, eof)
		if errors.Is(err, errIncompleteMessage) {
			break
		}
		if err != nil || parsed.consumed <= 0 || parsed.consumed > len(flow.stream) {
			r.disableFlow(flow)
			break
		}
		parsed.message.PacketSequences = r.consumeStream(flow, parsed.consumed)
		flow.nextMessageID++
		messageID := flow.nextMessageID
		if parsed.httpRequest != nil {
			parsed.httpRequest.messageID = messageID
			flow.httpRequests = append(flow.httpRequests, parsed.httpRequest)
		}
		if parsed.httpResponse != nil && len(flow.httpRequests) > 0 && flow.httpRequests[0] == parsed.httpResponse &&
			(parsed.httpStatus < 100 || parsed.httpStatus >= 200 || parsed.httpStatus == 101) {
			flow.httpRequests = flow.httpRequests[1:]
		}
		var dnsRequest *dnsRequestContext
		if parsed.dnsResponse {
			queue := flow.dnsQueries[parsed.dnsID]
			if len(queue) > 0 {
				dnsRequest = &queue[0]
				flow.dnsQueries[parsed.dnsID] = queue[1:]
			}
		}
		parsed.message = annotateMessage(parsed.message, flowID, messageID, parsed.httpResponse, dnsRequest)
		if parsed.dns && !parsed.dnsResponse {
			flow.dnsQueries[parsed.dnsID] = append(flow.dnsQueries[parsed.dnsID], dnsRequestContext{messageID: messageID, question: parsed.dnsQuestion})
		}
		messages = append(messages, parsed.message)
	}
	return messages
}

func (r *Reassembler) parseNext(flow *flowState, eof bool) (parsedApplication, error) {
	if candidate, incomplete := http1Candidate(flow.stream); candidate {
		var request *httpRequestContext
		if len(flow.httpRequests) > 0 {
			request = flow.httpRequests[0]
		}
		return parseHTTP1Message(flow.stream, eof, request)
	} else if incomplete {
		return parsedApplication{}, errIncompleteMessage
	}
	if len(flow.stream) < 2 {
		return parsedApplication{}, errIncompleteMessage
	}
	length := int(flow.stream[0])<<8 | int(flow.stream[1])
	if length < 12 {
		return parsedApplication{}, fmt.Errorf("invalid TCP DNS length %d", length)
	}
	if len(flow.stream) < length+2 {
		if eof {
			return parsedApplication{}, fmt.Errorf("truncated TCP DNS message")
		}
		return parsedApplication{}, errIncompleteMessage
	}
	message, event, err := parseDNSMessage(flow.stream[:length+2], true)
	if err != nil {
		return parsedApplication{}, err
	}
	return parsedApplication{message: message, consumed: length + 2, dns: true, dnsID: event.id, dnsResponse: event.response, dnsQuestion: event.question}, nil
}

func (r *Reassembler) consumeStream(flow *flowState, count int) []uint64 {
	set := make(map[uint64]struct{})
	for _, span := range flow.streamPackets {
		if span.start < count && span.end > 0 {
			for _, sequence := range span.packetSequences {
				set[sequence] = struct{}{}
			}
		}
	}
	sequences := make([]uint64, 0, len(set))
	for sequence := range set {
		sequences = append(sequences, sequence)
	}
	sort.Slice(sequences, func(i, j int) bool { return sequences[i] < sequences[j] })

	remaining := len(flow.stream) - count
	if remaining == 0 {
		flow.stream = nil
	} else {
		flow.stream = append([]byte(nil), flow.stream[count:]...)
	}
	flow.buffered -= count
	r.used -= count
	spans := flow.streamPackets[:0]
	for _, span := range flow.streamPackets {
		span.start -= count
		span.end -= count
		if span.end > 0 {
			if span.start < 0 {
				span.start = 0
			}
			spans = append(spans, span)
		}
	}
	flow.streamPackets = spans
	return sequences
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
