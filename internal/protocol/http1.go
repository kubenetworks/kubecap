package protocol

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
)

type httpRequestContext struct {
	method         string
	target         string
	redactedTarget string
	messageID      uint64
}

// ParseHTTP1 parses one complete HTTP/1.x request or response, including its
// Content-Length, chunked, or (for responses) close-delimited body.
func ParseHTTP1(data []byte) (ApplicationMessage, error) {
	parsed, err := parseHTTP1Message(data, true, nil)
	return parsed.message, err
}

func http1Candidate(data []byte) (candidate, incomplete bool) {
	prefixes := []string{"HTTP/", "GET ", "HEAD ", "POST ", "PUT ", "DELETE ", "OPTIONS ", "PATCH ", "CONNECT ", "TRACE "}
	for _, prefix := range prefixes {
		if len(data) >= len(prefix) && string(data[:len(prefix)]) == prefix {
			return true, false
		}
		if len(data) < len(prefix) && string(data) == prefix[:len(data)] {
			return false, true
		}
	}
	return false, false
}

func parseHTTP1Message(data []byte, eof bool, previousRequest *httpRequestContext) (parsedApplication, error) {
	if len(data) == 0 {
		if eof {
			return parsedApplication{}, io.EOF
		}
		return parsedApplication{}, errIncompleteMessage
	}
	reader := bufio.NewReader(bytes.NewReader(data))
	if strings.HasPrefix(string(data), "HTTP/") {
		return readHTTP1Response(data, reader, eof, previousRequest)
	}
	return readHTTP1Request(data, reader, eof)
}

func readHTTP1Request(data []byte, reader *bufio.Reader, eof bool) (parsedApplication, error) {
	request, err := http.ReadRequest(reader)
	if err != nil {
		if !eof && !http1HeaderComplete(data) {
			return parsedApplication{}, errIncompleteMessage
		}
		return parsedApplication{}, http1ReadError(err, eof)
	}
	body, err := io.ReadAll(request.Body)
	if err != nil {
		if !eof {
			return parsedApplication{}, errIncompleteMessage
		}
		return parsedApplication{}, err
	}
	consumed := len(data) - reader.Buffered()
	context := &httpRequestContext{method: request.Method, target: request.RequestURI, redactedTarget: redactedHTTPTarget(request.RequestURI)}
	full := map[string]any{
		"kind":         "request",
		"method":       request.Method,
		"target":       request.RequestURI,
		"http_version": request.Proto,
		"host":         request.Host,
		"headers":      cloneHeaders(request.Header),
		"body":         string(body),
		"body_bytes":   len(body),
	}
	if len(request.Trailer) > 0 {
		full["trailers"] = cloneHeaders(request.Trailer)
	}
	redacted := map[string]any{
		"kind":         "request",
		"method":       request.Method,
		"target":       context.redactedTarget,
		"http_version": request.Proto,
		"host":         request.Host,
		"headers":      redactedHeaders(request.Header),
		"body_bytes":   len(body),
	}
	if len(request.Trailer) > 0 {
		redacted["trailers"] = redactedHeaders(request.Trailer)
	}
	message, err := makeHTTP1Message("HTTP/1.1", request.Method+" "+context.redactedTarget, full, redacted)
	if err != nil {
		return parsedApplication{}, err
	}
	return parsedApplication{message: message, consumed: consumed, httpRequest: context}, nil
}

func readHTTP1Response(data []byte, reader *bufio.Reader, eof bool, previousRequest *httpRequestContext) (parsedApplication, error) {
	var requestHint *http.Request
	if previousRequest != nil {
		requestHint = &http.Request{Method: previousRequest.method}
	}
	response, err := http.ReadResponse(reader, requestHint)
	if err != nil {
		if !eof && !http1HeaderComplete(data) {
			return parsedApplication{}, errIncompleteMessage
		}
		return parsedApplication{}, http1ReadError(err, eof)
	}
	closeDelimited := response.Body != http.NoBody && response.ContentLength < 0 && len(response.TransferEncoding) == 0
	if closeDelimited && !eof {
		return parsedApplication{}, errIncompleteMessage
	}
	body, err := io.ReadAll(response.Body)
	if err != nil {
		if !eof {
			return parsedApplication{}, errIncompleteMessage
		}
		return parsedApplication{}, err
	}
	consumed := len(data) - reader.Buffered()
	full := map[string]any{
		"kind":         "response",
		"http_version": response.Proto,
		"status":       response.StatusCode,
		"status_text":  response.Status,
		"headers":      cloneHeaders(response.Header),
		"body":         string(body),
		"body_bytes":   len(body),
	}
	redacted := map[string]any{
		"kind":         "response",
		"http_version": response.Proto,
		"status":       response.StatusCode,
		"status_text":  response.Status,
		"headers":      redactedHeaders(response.Header),
		"body_bytes":   len(body),
	}
	if len(response.Trailer) > 0 {
		full["trailers"] = cloneHeaders(response.Trailer)
		redacted["trailers"] = redactedHeaders(response.Trailer)
	}
	if previousRequest != nil {
		full["request"] = map[string]any{"method": previousRequest.method, "target": previousRequest.target}
		redacted["request"] = map[string]any{"method": previousRequest.method, "target": previousRequest.redactedTarget}
	}
	message, err := makeHTTP1Message(response.Proto, response.Proto+" "+response.Status, full, redacted)
	if err != nil {
		return parsedApplication{}, err
	}
	return parsedApplication{message: message, consumed: consumed, httpResponse: previousRequest, httpStatus: response.StatusCode}, nil
}

func http1HeaderComplete(data []byte) bool {
	return bytes.Contains(data, []byte("\r\n\r\n")) || bytes.Contains(data, []byte("\n\n"))
}

func http1ReadError(err error, eof bool) error {
	if !eof && (errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF)) {
		return errIncompleteMessage
	}
	return err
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
	if index := strings.IndexAny(target, "?#"); index >= 0 {
		target = target[:index]
	}
	if target == "" {
		return "/"
	}
	return target
}

var sensitiveHTTPHeaders = map[string]struct{}{
	"authorization":       {},
	"proxy-authorization": {},
	"cookie":              {},
	"set-cookie":          {},
	"x-api-key":           {},
	"api-key":             {},
	"x-auth-token":        {},
	"x-access-token":      {},
	"x-csrf-token":        {},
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
