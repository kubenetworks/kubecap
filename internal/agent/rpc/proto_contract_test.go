package rpc

import (
	"testing"

	agentv1 "github.com/kubenetworks/kubecap/api/agent/v1"
)

func TestCaptureUsesServerStream(t *testing.T) {
	desc := agentv1.Agent_ServiceDesc.Streams[0]
	if desc.StreamName != "Capture" || !desc.ServerStreams || desc.ClientStreams {
		t.Fatalf("unexpected Capture stream descriptor: %#v", desc)
	}
}
