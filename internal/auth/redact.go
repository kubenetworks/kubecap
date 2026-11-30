package auth

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"net/url"
	"strings"

	"github.com/kubenetworks/kubecap/internal/traffic"
)

var sensitiveHeaders = map[string]struct{}{
	"authorization": {}, "proxy-authorization": {}, "cookie": {}, "set-cookie": {},
	"x-api-key": {}, "api-key": {}, "x-auth-token": {}, "x-access-token": {}, "x-csrf-token": {},
}

// RedactTarget retains the request path while removing query strings,
// fragments, and absolute-URL userinfo.
func RedactTarget(target string) string {
	parsed, err := url.Parse(target)
	if err == nil && parsed.Host != "" {
		parsed.User = nil
		parsed.RawQuery = ""
		parsed.ForceQuery = false
		parsed.Fragment = ""
		parsed.RawFragment = ""
		return parsed.String()
	}
	if index := strings.IndexAny(target, "?#"); index >= 0 {
		target = target[:index]
	}
	if err != nil {
		target = stripMalformedUserinfo(target)
	}
	if target == "" {
		return "/"
	}
	return target
}

func stripMalformedUserinfo(target string) string {
	schemeEnd := strings.Index(target, "://")
	if schemeEnd < 0 {
		return target
	}
	authorityStart := schemeEnd + 3
	authorityEnd := len(target)
	if slash := strings.IndexByte(target[authorityStart:], '/'); slash >= 0 {
		authorityEnd = authorityStart + slash
	}
	authority := target[authorityStart:authorityEnd]
	if at := strings.LastIndexByte(authority, '@'); at >= 0 {
		target = target[:authorityStart] + authority[at+1:] + target[authorityEnd:]
	}
	return target
}

// RedactHeaders removes credential-bearing headers and independently copies
// every retained value slice.
func RedactHeaders(headers http.Header) http.Header {
	if headers == nil {
		return nil
	}
	redacted := make(http.Header, len(headers))
	for name, values := range headers {
		if _, sensitive := sensitiveHeaders[strings.ToLower(name)]; sensitive {
			continue
		}
		redacted[name] = append([]string(nil), values...)
	}
	return redacted
}

// RedactSummary constructs a summary without exposing full request targets.
func RedactSummary(method, target string) string {
	target = RedactTarget(target)
	if method == "" {
		return target
	}
	return method + " " + target
}

// RedactMessage converts full Task 9 protocol details to their viewtraffic
// representation. The input, including packet provenance, is not mutated.
func RedactMessage(message traffic.ProtocolMessage) traffic.ProtocolMessage {
	if message.Target != "" {
		message.Target = RedactTarget(message.Target)
	}
	message.DetailsJSON = redactDetailsJSON(message.DetailsJSON)
	message.PacketSequences = append([]uint64(nil), message.PacketSequences...)
	return message
}

func redactDetailsJSON(details string) string {
	if details == "" {
		return ""
	}
	decoder := json.NewDecoder(bytes.NewBufferString(details))
	decoder.UseNumber()
	var value any
	if err := decoder.Decode(&value); err != nil {
		return "{}"
	}
	var trailing any
	if err := decoder.Decode(&trailing); err != io.EOF {
		return "{}"
	}
	if _, ok := value.(map[string]any); !ok {
		return "{}"
	}
	encoded, err := json.Marshal(redactJSONValue(value))
	if err != nil {
		return "{}"
	}
	return string(encoded)
}

func redactJSONValue(value any) any {
	switch typed := value.(type) {
	case map[string]any:
		for key, child := range typed {
			switch strings.ToLower(key) {
			case "body", "payload", "raw", "raw_packet", "rawpacket", "summary":
				delete(typed, key)
			case "target":
				if target, ok := child.(string); ok {
					typed[key] = RedactTarget(target)
				} else {
					delete(typed, key)
				}
			case "headers", "trailers":
				typed[key] = redactJSONHeaders(child)
			default:
				typed[key] = redactJSONValue(child)
			}
		}
		return typed
	case []any:
		for index, child := range typed {
			typed[index] = redactJSONValue(child)
		}
		return typed
	default:
		return value
	}
}

func redactJSONHeaders(value any) map[string]any {
	headers, ok := value.(map[string]any)
	if !ok {
		return map[string]any{}
	}
	for name, values := range headers {
		if _, sensitive := sensitiveHeaders[strings.ToLower(name)]; sensitive {
			delete(headers, name)
			continue
		}
		headers[name] = redactJSONValue(values)
	}
	return headers
}
