package protocol

import (
	"bufio"
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/textproto"
	"net/url"
	"strconv"
	"strings"
	"time"
)

type httpRequestContext struct {
	method         string
	target         string
	redactedTarget string
	messageID      uint64
	charged        bool
	chargedBytes   int
	timestamp      time.Time
}

type httpBodyKind uint8

const (
	httpBodyFixed httpBodyKind = iota
	httpBodyChunked
	httpBodyClose
)

type httpChunkState uint8

const (
	httpChunkSize httpChunkState = iota
	httpChunkData
	httpChunkDataCR
	httpChunkDataLF
	httpChunkTrailers
)

type httpMessageState struct {
	request  *http.Request
	response *http.Response
	previous *httpRequestContext
	context  *httpRequestContext
	upgraded bool

	readingHeader bool
	header        []byte
	bodyKind      httpBodyKind
	remaining     int64
	body          []byte
	chunkState    httpChunkState
	chunkLine     []byte
	packets       map[uint64]struct{}
	timestamp     time.Time
}

type httpMessageParser struct {
	responses bool
	legacy    bool
	current   *httpMessageState
	hint      func() *httpRequestContext
	onRequest func(*httpRequestContext)
	stopped   bool
	onEvent   func(*httpEvent)
}

type httpEvent struct {
	request   *http.Request
	response  *http.Response
	previous  *httpRequestContext
	context   *httpRequestContext
	upgraded  bool
	body      []byte
	packets   map[uint64]struct{}
	timestamp time.Time
}

func newHTTPMessageParser(responses, legacy bool) *httpMessageParser {
	return &httpMessageParser{responses: responses, legacy: legacy}
}

// ParseHTTP1 parses one complete request or response. Streaming callers use the
// same incremental parser through Reassembler rather than reparsing prefixes.
func ParseHTTP1(data []byte) (ApplicationMessage, error) {
	if len(data) == 0 {
		return ApplicationMessage{}, io.EOF
	}
	parser := newHTTPMessageParser(bytes.HasPrefix(data, []byte("HTTP/")), false)
	events, err := parser.feed(nil, nil, data, nil, nil, time.Time{})
	if err != nil {
		return ApplicationMessage{}, err
	}
	event, incomplete, err := parser.finish(nil, nil)
	if err != nil {
		return ApplicationMessage{}, err
	}
	if event != nil {
		events = append(events, event)
	}
	if len(events) == 0 || incomplete {
		return ApplicationMessage{}, io.ErrUnexpectedEOF
	}
	if len(events) != 1 {
		return ApplicationMessage{}, fmt.Errorf("multiple HTTP messages in one input")
	}
	message, _ := events[0].message()
	return message, nil
}

func (p *httpMessageParser) feed(r *Reassembler, flow *flowState, data []byte, packets []uint64, hint *httpRequestContext, timestamp time.Time) ([]*httpEvent, error) {
	var events []*httpEvent
	for len(data) > 0 {
		if p.stopped {
			return events, nil
		}
		if p.current == nil {
			messageHint := hint
			if p.hint != nil {
				messageHint = p.hint()
			}
			p.current = &httpMessageState{readingHeader: true, previous: messageHint, packets: make(map[uint64]struct{}), timestamp: timestamp}
		}
		for _, packet := range packets {
			if r == nil {
				p.current.packets[packet] = struct{}{}
			} else if !r.addPacket(flow, p.current.packets, packet) {
				return events, fmt.Errorf("HTTP packet provenance budget exceeded")
			}
		}
		state := p.current
		if state.readingHeader {
			b := data[0]
			data = data[1:]
			if !reserveParserBytes(r, flow, 1) {
				return events, fmt.Errorf("HTTP header buffering budget exceeded")
			}
			state.header = append(state.header, b)
			complete := false
			if len(state.header) >= 4 {
				suffix := state.header[len(state.header)-4:]
				complete = bytes.Equal(suffix, []byte("\r\n\r\n"))
			}
			if !complete && len(state.header) >= 3 {
				suffix := state.header[len(state.header)-3:]
				complete = bytes.Equal(suffix, []byte("\r\n\n")) || bytes.Equal(suffix, []byte("\n\r\n"))
			}
			if !complete && len(state.header) >= 2 && bytes.Equal(state.header[len(state.header)-2:], []byte("\n\n")) {
				complete = true
			}
			if !complete {
				continue
			}
			if err := p.parseHeader(r, flow, state); err != nil {
				return events, err
			}
			if p.stopped {
				return events, nil
			}
			if p.messageHasNoBody(state) {
				events = p.emit(events, p.finishCurrent(r, flow))
				continue
			}
			continue
		}

		switch state.bodyKind {
		case httpBodyFixed:
			need := state.remaining
			if need > int64(len(data)) {
				need = int64(len(data))
			}
			if need > 0 {
				if !reserveParserBytes(r, flow, int(need)) {
					return events, fmt.Errorf("HTTP body buffering budget exceeded")
				}
				state.body = append(state.body, data[:int(need)]...)
				data = data[int(need):]
				state.remaining -= need
			}
			if state.remaining == 0 {
				events = p.emit(events, p.finishCurrent(r, flow))
			}
		case httpBodyClose:
			if !reserveParserBytes(r, flow, len(data)) {
				return events, fmt.Errorf("HTTP close-delimited body budget exceeded")
			}
			state.body = append(state.body, data...)
			data = nil
		case httpBodyChunked:
			consumed, complete, err := p.feedChunk(r, flow, state, data)
			if err != nil {
				return events, err
			}
			data = data[consumed:]
			if complete {
				events = p.emit(events, p.finishCurrent(r, flow))
			}
		}
	}
	return events, nil
}

func (p *httpMessageParser) parseHeader(r *Reassembler, flow *flowState, state *httpMessageState) error {
	header := state.header
	// Without an observed handshake, canonical endpoint ordering can label the
	// actual client as either stream direction. Detect response framing from the
	// start line rather than guessing request/response roles from that label.
	isResponse := bytes.HasPrefix(header, []byte("HTTP/"))
	reader := bufio.NewReader(bytes.NewReader(header))
	if isResponse {
		var hint *http.Request
		if state.previous != nil {
			hint = &http.Request{Method: state.previous.method}
		}
		response, err := http.ReadResponse(reader, hint)
		if err != nil {
			return err
		}
		state.response = response
		state.upgraded = response.StatusCode == http.StatusSwitchingProtocols ||
			(response.StatusCode >= 200 && response.StatusCode < 300 && state.previous != nil && state.previous.method == http.MethodConnect)
	} else {
		request, err := http.ReadRequest(reader)
		if err != nil {
			return err
		}
		state.request = request
		state.context = &httpRequestContext{method: request.Method, target: request.RequestURI, redactedTarget: redactedHTTPTarget(request.RequestURI), timestamp: state.timestamp}
	}
	releaseParserBytes(r, flow, len(header))
	state.header = nil
	state.readingHeader = false
	state.chunkState = httpChunkSize
	if state.request != nil && p.onRequest != nil {
		p.onRequest(state.context)
	}

	if state.request != nil {
		switch {
		case len(state.request.TransferEncoding) > 0:
			state.bodyKind = httpBodyChunked
		case state.request.ContentLength > 0:
			state.bodyKind = httpBodyFixed
			state.remaining = state.request.ContentLength
		}
	} else {
		switch {
		case len(state.response.TransferEncoding) > 0:
			state.bodyKind = httpBodyChunked
		case state.response.ContentLength >= 0:
			state.bodyKind = httpBodyFixed
			state.remaining = state.response.ContentLength
		default:
			state.bodyKind = httpBodyClose
		}
	}
	return nil
}

func (p *httpMessageParser) messageHasNoBody(state *httpMessageState) bool {
	if state.upgraded {
		return true
	}
	if state.request != nil {
		return state.request.Body == http.NoBody || len(state.request.TransferEncoding) == 0 && state.request.ContentLength <= 0
	}
	return state.response.Body == http.NoBody
}

func (p *httpMessageParser) feedChunk(r *Reassembler, flow *flowState, state *httpMessageState, data []byte) (int, bool, error) {
	consumed := 0
	for consumed < len(data) {
		switch state.chunkState {
		case httpChunkSize, httpChunkTrailers:
			b := data[consumed]
			consumed++
			if !reserveParserBytes(r, flow, 1) {
				return consumed, false, fmt.Errorf("HTTP chunk line budget exceeded")
			}
			state.chunkLine = append(state.chunkLine, b)
			if b != '\n' {
				continue
			}
			line := state.chunkLine
			releaseParserBytes(r, flow, len(line))
			state.chunkLine = nil
			line = bytes.TrimSuffix(line, []byte("\n"))
			line = bytes.TrimSuffix(line, []byte("\r"))
			if state.chunkState == httpChunkTrailers {
				if len(line) == 0 {
					return consumed, true, nil
				}
				if err := addHTTPTrailer(state, line); err != nil {
					return consumed, false, err
				}
				continue
			}
			sizeText := string(line)
			if semicolon := strings.IndexByte(sizeText, ';'); semicolon >= 0 {
				sizeText = sizeText[:semicolon]
			}
			sizeText = strings.TrimSpace(sizeText)
			if sizeText == "" {
				return consumed, false, fmt.Errorf("empty HTTP chunk size")
			}
			size, err := strconv.ParseUint(sizeText, 16, 63)
			if err != nil {
				return consumed, false, fmt.Errorf("invalid HTTP chunk size: %w", err)
			}
			if size == 0 {
				state.chunkState = httpChunkTrailers
			} else {
				state.remaining = int64(size)
				state.chunkState = httpChunkData
			}
		case httpChunkData:
			need := state.remaining
			if need > int64(len(data)-consumed) {
				need = int64(len(data) - consumed)
			}
			if need > 0 {
				if !reserveParserBytes(r, flow, int(need)) {
					return consumed, false, fmt.Errorf("HTTP chunk data budget exceeded")
				}
				state.body = append(state.body, data[consumed:consumed+int(need)]...)
				consumed += int(need)
				state.remaining -= need
			}
			if state.remaining == 0 {
				state.chunkState = httpChunkDataCR
			}
		case httpChunkDataCR:
			b := data[consumed]
			consumed++
			switch b {
			case '\n':
				state.chunkState = httpChunkSize
			case '\r':
				state.chunkState = httpChunkDataLF
			default:
				return consumed, false, fmt.Errorf("missing HTTP chunk data terminator")
			}
		case httpChunkDataLF:
			if data[consumed] != '\n' {
				return consumed, false, fmt.Errorf("malformed HTTP chunk CRLF")
			}
			consumed++
			state.chunkState = httpChunkSize
		}
	}
	return consumed, false, nil
}

func addHTTPTrailer(state *httpMessageState, line []byte) error {
	name, value, exists := strings.Cut(string(line), ":")
	if !exists || name == "" {
		return fmt.Errorf("malformed HTTP trailer")
	}
	for i := 0; i < len(name); i++ {
		if !validHTTPTokenByte(name[i]) {
			return fmt.Errorf("invalid HTTP trailer name")
		}
	}
	canonical := textproto.CanonicalMIMEHeaderKey(name)
	value = strings.TrimSpace(value)
	if state.request != nil {
		if state.request.Trailer == nil {
			state.request.Trailer = make(http.Header)
		}
		state.request.Trailer.Add(canonical, value)
	} else {
		if state.response.Trailer == nil {
			state.response.Trailer = make(http.Header)
		}
		state.response.Trailer.Add(canonical, value)
	}
	return nil
}

func (p *httpMessageParser) emit(events []*httpEvent, event *httpEvent) []*httpEvent {
	if p.onEvent != nil {
		p.onEvent(event)
		return events
	}
	return append(events, event)
}

func (p *httpMessageParser) finishCurrent(r *Reassembler, flow *flowState) *httpEvent {
	state := p.current
	event := &httpEvent{request: state.request, response: state.response, previous: state.previous, context: state.context, upgraded: state.upgraded, body: state.body, packets: state.packets, timestamp: state.timestamp}
	releaseParserBytes(r, flow, len(state.body)+len(state.header)+len(state.chunkLine))
	p.current = nil
	return event
}

func (p *httpMessageParser) finish(r *Reassembler, flow *flowState) (*httpEvent, bool, error) {
	if p.current == nil {
		return nil, false, nil
	}
	if !p.current.readingHeader && p.current.bodyKind == httpBodyClose {
		return p.finishCurrent(r, flow), false, nil
	}
	p.release(r, flow)
	return nil, true, nil
}

func (p *httpMessageParser) release(r *Reassembler, flow *flowState) {
	if p.current == nil {
		return
	}
	releaseParserBytes(r, flow, len(p.current.header)+len(p.current.body)+len(p.current.chunkLine))
	if r != nil {
		r.releasePacketSet(flow, p.current.packets)
	}
	p.current = nil
}

func reserveParserBytes(r *Reassembler, flow *flowState, count int) bool {
	if r == nil {
		return true
	}
	return r.reserve(flow, count)
}

func releaseParserBytes(r *Reassembler, flow *flowState, count int) {
	if r != nil {
		r.release(flow, count)
	}
}

func (e *httpEvent) message() (ApplicationMessage, *httpRequestContext) {
	if e.request != nil {
		request := e.request
		context := e.context
		if context == nil {
			context = &httpRequestContext{method: request.Method, target: request.RequestURI, redactedTarget: redactedHTTPTarget(request.RequestURI), timestamp: e.timestamp}
		}
		full := map[string]any{
			"kind": "request", "method": request.Method, "target": request.RequestURI,
			"http_version": request.Proto, "host": request.Host,
			"headers": cloneHeaders(request.Header), "body": string(e.body), "body_bytes": len(e.body),
		}
		redacted := map[string]any{
			"kind": "request", "method": request.Method, "target": context.redactedTarget,
			"http_version": request.Proto, "host": request.Host,
			"headers": redactedHeaders(request.Header), "body_bytes": len(e.body),
		}
		if len(request.Trailer) > 0 {
			full["trailers"] = cloneHeaders(request.Trailer)
			redacted["trailers"] = redactedHeaders(request.Trailer)
		}
		message, _ := makeHTTP1Message(request.Proto, request.Method+" "+context.redactedTarget, full, redacted)
		return message, context
	}

	response := e.response
	full := map[string]any{
		"kind": "response", "http_version": response.Proto,
		"status": response.StatusCode, "status_text": response.Status,
		"headers": cloneHeaders(response.Header), "body": string(e.body), "body_bytes": len(e.body),
	}
	redacted := map[string]any{
		"kind": "response", "http_version": response.Proto,
		"status": response.StatusCode, "status_text": response.Status,
		"headers": redactedHeaders(response.Header), "body_bytes": len(e.body),
	}
	if len(response.Trailer) > 0 {
		full["trailers"] = cloneHeaders(response.Trailer)
		redacted["trailers"] = redactedHeaders(response.Trailer)
	}
	if e.previous != nil {
		full["request"] = map[string]any{"method": e.previous.method, "target": e.previous.target}
		redacted["request"] = map[string]any{"method": e.previous.method, "target": e.previous.redactedTarget}
	}
	message, _ := makeHTTP1Message(response.Proto, response.Proto+" "+response.Status, full, redacted)
	return message, nil
}

func makeHTTP1Message(protocol, summary string, full, redacted map[string]any) (ApplicationMessage, error) {
	fullJSON, err := json.Marshal(full)
	if err != nil {
		return ApplicationMessage{}, fmt.Errorf("marshal full HTTP details: %w", err)
	}
	redactedJSON, err := json.Marshal(redacted)
	if err != nil {
		return ApplicationMessage{}, fmt.Errorf("marshal redacted HTTP details: %w", err)
	}
	return ApplicationMessage{Protocol: protocol, Summary: summary, FullDetailsJSON: fullJSON, RedactedDetailsJSON: redactedJSON}, nil
}

func redactedHTTPTarget(target string) string {
	if parsed, err := url.Parse(target); err == nil && parsed.IsAbs() && parsed.Host != "" {
		parsed.User = nil
		parsed.RawQuery = ""
		parsed.ForceQuery = false
		parsed.Fragment = ""
		return parsed.String()
	}
	if index := strings.IndexAny(target, "?#"); index >= 0 {
		target = target[:index]
	}
	if target == "" {
		return "/"
	}
	return target
}

var sensitiveHTTPHeaders = map[string]struct{}{
	"authorization": {}, "proxy-authorization": {}, "cookie": {}, "set-cookie": {},
	"x-api-key": {}, "api-key": {}, "x-auth-token": {}, "x-access-token": {}, "x-csrf-token": {},
}

func cloneHeaders(headers http.Header) map[string][]string {
	cloned := make(map[string][]string, len(headers))
	for name, values := range headers {
		cloned[name] = append([]string(nil), values...)
	}
	return cloned
}

func redactedHeaders(headers http.Header) map[string][]string {
	redacted := make(map[string][]string, len(headers))
	for name, values := range headers {
		if _, sensitive := sensitiveHTTPHeaders[strings.ToLower(name)]; sensitive {
			continue
		}
		redacted[name] = append([]string(nil), values...)
	}
	return redacted
}
