package auth

import (
	"encoding/json"
	"net/http"
	"reflect"
	"strings"
	"testing"

	"github.com/kubenetworks/kubecap/internal/traffic"
)

func TestRedactTargetStripsQueriesFragmentsAndUserinfo(t *testing.T) {
	tests := []struct {
		name   string
		target string
		want   string
	}{
		{name: "origin form", target: "/search?token=query-secret#fragment-secret", want: "/search"},
		{name: "absolute URL", target: "https://alice:userinfo-secret@example.com/private?token=query-secret#fragment-secret", want: "https://example.com/private"},
		{name: "network path", target: "//bob:userinfo-secret@example.com/path?token=query-secret", want: "//example.com/path"},
		{name: "empty query", target: "/healthz?", want: "/healthz"},
		{name: "query only", target: "?token=query-secret", want: "/"},
		{name: "asterisk", target: "*", want: "*"},
		{name: "already safe", target: "/healthz", want: "/healthz"},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			got := RedactTarget(test.target)
			if got != test.want {
				t.Fatalf("RedactTarget(%q)=%q, want %q", test.target, got, test.want)
			}
			for _, secret := range []string{"query-secret", "fragment-secret", "userinfo-secret"} {
				if strings.Contains(got, secret) {
					t.Fatalf("redacted target %q contains %q", got, secret)
				}
			}
		})
	}
}

func TestRedactTargetMalformedAbsoluteURLDoesNotLeakUserinfo(t *testing.T) {
	got := RedactTarget("https://alice:userinfo-secret@%zz/path?token=query-secret")
	if strings.Contains(got, "alice") || strings.Contains(got, "userinfo-secret") || strings.Contains(got, "query-secret") {
		t.Fatalf("malformed absolute target leaked credentials: %q", got)
	}
}

var userinfoEdgeTargets = []struct {
	name   string
	target string
	want   string
}{
	{name: "absolute URL with empty host", target: "https://alice:secret@", want: "https:"},
	{name: "network path with empty host", target: "//alice:secret@", want: "/"},
	{name: "malformed network path", target: "//alice:secret@%zz/path", want: "/"},
}

func TestRedactTargetClosesEmptyHostAndMalformedNetworkUserinfoLeaks(t *testing.T) {
	for _, test := range userinfoEdgeTargets {
		t.Run(test.name, func(t *testing.T) {
			got := RedactTarget(test.target)
			if got != test.want || strings.Contains(got, "alice") || strings.Contains(got, "secret") {
				t.Fatalf("RedactTarget(%q)=%q, want safe %q", test.target, got, test.want)
			}
		})
	}
}

func TestRedactHeadersRemovesSensitiveValuesCaseInsensitively(t *testing.T) {
	headers := http.Header{
		"Authorization":       {"Bearer authorization-secret"},
		"proxy-authorization": {"Basic proxy-secret"},
		"Cookie":              {"session=cookie-secret"},
		"Set-Cookie":          {"session=set-cookie-secret"},
		"X-Api-Key":           {"api-key-secret"},
		"Api-Key":             {"other-api-key-secret"},
		"X-Auth-Token":        {"auth-token-secret"},
		"X-Access-Token":      {"access-token-secret"},
		"X-Csrf-Token":        {"csrf-token-secret"},
		"Content-Type":        {"application/json"},
		"X-Request-Id":        {"request-id"},
	}
	redacted := RedactHeaders(headers)
	want := http.Header{"Content-Type": {"application/json"}, "X-Request-Id": {"request-id"}}
	if !reflect.DeepEqual(redacted, want) {
		t.Fatalf("redacted headers=%v, want %v", redacted, want)
	}
	headers["Content-Type"][0] = "changed"
	redacted["X-Request-Id"][0] = "also-changed"
	if headers["X-Request-Id"][0] != "request-id" {
		t.Fatal("redaction mutated an input header value")
	}
	if RedactHeaders(nil) != nil {
		t.Fatal("nil headers should remain nil")
	}
}

func TestRedactSummaryUsesOnlyMethodAndSafeTarget(t *testing.T) {
	got := RedactSummary("GET", "https://alice:userinfo-secret@example.com/healthz?token=query-secret")
	if got != "GET https://example.com/healthz" {
		t.Fatalf("summary=%q", got)
	}
	if strings.Contains(got, "userinfo-secret") || strings.Contains(got, "query-secret") {
		t.Fatalf("summary leaked a secret: %q", got)
	}
}

func TestRedactSummaryClosesEmptyHostAndMalformedNetworkUserinfoLeaks(t *testing.T) {
	for _, test := range userinfoEdgeTargets {
		t.Run(test.name, func(t *testing.T) {
			got := RedactSummary("GET", test.target)
			if got != "GET "+test.want || strings.Contains(got, "alice") || strings.Contains(got, "secret") {
				t.Fatalf("RedactSummary(%q)=%q, want safe %q", test.target, got, "GET "+test.want)
			}
		})
	}
}

func TestRedactNestedMessageClosesEmptyHostAndMalformedNetworkUserinfoLeaks(t *testing.T) {
	for _, test := range userinfoEdgeTargets {
		t.Run(test.name, func(t *testing.T) {
			details, err := json.Marshal(map[string]any{"request": map[string]any{"target": test.target}})
			if err != nil {
				t.Fatal(err)
			}
			message := RedactMessage(traffic.ProtocolMessage{DetailsJSON: string(details)})
			if strings.Contains(message.DetailsJSON, "alice") || strings.Contains(message.DetailsJSON, "secret") {
				t.Fatalf("nested message leaked userinfo: %s", message.DetailsJSON)
			}
			var decoded struct {
				Request struct {
					Target string `json:"target"`
				} `json:"request"`
			}
			if err := json.Unmarshal([]byte(message.DetailsJSON), &decoded); err != nil {
				t.Fatal(err)
			}
			if decoded.Request.Target != test.want {
				t.Fatalf("nested target=%q, want %q", decoded.Request.Target, test.want)
			}
		})
	}
}

func TestRedactMessageProducesSafeIndependentDetails(t *testing.T) {
	const fullDetails = `{
		"kind":"request",
		"flow_id":18446744073709551615,
		"method":"GET",
		"target":"https://alice:userinfo-secret@example.com/orders?token=query-secret",
		"summary":"GET https://alice:userinfo-secret@example.com/orders?token=query-secret",
		"headers":{"Authorization":"Bearer authorization-secret","Cookie":["cookie-secret"],"Content-Type":["application/json"]},
		"trailers":{"Set-Cookie":"set-cookie-secret","X-Trace":"trace-id"},
		"body":"body-secret",
		"body_bytes":11,
		"request":{"method":"GET","target":"/orders?token=nested-query-secret"}
	}`
	original := traffic.ProtocolMessage{
		Method:          "GET",
		Target:          "https://alice:userinfo-secret@example.com/orders?token=query-secret",
		DetailsJSON:     fullDetails,
		PacketSequences: []uint64{7, 8},
	}
	redacted := RedactMessage(original)
	if redacted.Target != "https://example.com/orders" {
		t.Fatalf("target=%q", redacted.Target)
	}
	if original.Target == redacted.Target || original.DetailsJSON != fullDetails {
		t.Fatal("redaction mutated the full-detail message")
	}
	for _, secret := range []string{
		"userinfo-secret", "query-secret", "nested-query-secret", "authorization-secret",
		"cookie-secret", "set-cookie-secret", "body-secret",
	} {
		if strings.Contains(redacted.DetailsJSON, secret) || strings.Contains(redacted.Target, secret) {
			t.Fatalf("redacted message contains %q: %#v", secret, redacted)
		}
	}
	var details map[string]any
	if err := json.Unmarshal([]byte(redacted.DetailsJSON), &details); err != nil {
		t.Fatalf("invalid redacted JSON: %v", err)
	}
	if _, exists := details["body"]; exists {
		t.Fatal("redacted details retained the HTTP body")
	}
	if details["body_bytes"] != float64(11) || details["method"] != "GET" {
		t.Fatalf("safe details were not preserved: %#v", details)
	}
	if !strings.Contains(redacted.DetailsJSON, `"flow_id":18446744073709551615`) {
		t.Fatalf("large flow ID lost precision: %s", redacted.DetailsJSON)
	}
	headers := details["headers"].(map[string]any)
	if !reflect.DeepEqual(headers, map[string]any{"Content-Type": []any{"application/json"}}) {
		t.Fatalf("headers=%#v", headers)
	}
	trailers := details["trailers"].(map[string]any)
	if !reflect.DeepEqual(trailers, map[string]any{"X-Trace": "trace-id"}) {
		t.Fatalf("trailers=%#v", trailers)
	}
	request := details["request"].(map[string]any)
	if request["target"] != "/orders" {
		t.Fatalf("nested request target=%#v", request["target"])
	}
	if !reflect.DeepEqual(redacted.PacketSequences, original.PacketSequences) {
		t.Fatalf("packet sequences changed: %v", redacted.PacketSequences)
	}
}

func TestRedactMessageFailsClosedForMalformedDetails(t *testing.T) {
	message := RedactMessage(traffic.ProtocolMessage{DetailsJSON: `{"body":"body-secret"} trailing-secret`})
	if message.DetailsJSON != "{}" || strings.Contains(message.DetailsJSON, "secret") {
		t.Fatalf("malformed details were not discarded: %q", message.DetailsJSON)
	}
}
