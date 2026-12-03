package controller

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"math"
	"net"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"

	agentv1 "github.com/kubenetworks/kubecap/api/agent/v1"
	agentrpc "github.com/kubenetworks/kubecap/internal/agent/rpc"
	"github.com/kubenetworks/kubecap/internal/capture"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/types/known/timestamppb"
)

const (
	DefaultAgentPort = 9443
	// Five minutes covers ordinary scheduling/connection delays and permits up to
	// five minutes of Server/Agent clock skew with the Agent's future bound.
	captureStartRequestTTL = 5 * time.Minute
)

// AgentStream contains the production Info handshake followed by packet and
// statistics streams. Err is closed with the other channels when the stream is
// completely finished; a non-nil value is the terminal receive/protocol error.
type AgentStream struct {
	Info    capture.Info
	Packets <-chan capture.Packet
	Stats   <-chan capture.Stats
	Err     <-chan error
	// Stop requests controlled remote cleanup and returns only after the Agent
	// acknowledges that the predecessor engine has terminated.
	Stop AgentStopFunc
}

type AgentStopFunc func(context.Context) error

// AgentStopRegistrar publishes the controlled-stop handle immediately before
// Capture RPC issuance, before the initial Info receive can block.
type AgentStopRegistrar func(AgentStopFunc)

type AgentClient interface {
	Capture(context.Context, string, capture.Request, ...AgentStopRegistrar) (AgentStream, error)
}

type AgentStreamMetrics interface {
	AgentPackets(mode string, count uint64)
	AgentDropped(reason string, count uint64)
}

type AgentClientConfig struct {
	CAPath, CertPath, KeyPath string
	Port                      int
	Metrics                   AgentStreamMetrics
	Version                   string
}

// AgentCompatibilityError is returned before capture when the Server and Agent
// release majors differ. Development builds are compatible only with the exact
// same development version string.
type AgentCompatibilityError struct {
	ServerVersion string
	AgentVersion  string
}

func (e *AgentCompatibilityError) Error() string {
	return fmt.Sprintf("incompatible Agent version %q; Server version %q requires the same release major", e.AgentVersion, e.ServerVersion)
}

type grpcAgentClient struct {
	tlsConfig *tls.Config
	port      int
	metrics   AgentStreamMetrics
	version   string
}

func NewAgentClient(config AgentClientConfig) (AgentClient, error) {
	certificate, err := tls.LoadX509KeyPair(config.CertPath, config.KeyPath)
	if err != nil {
		return nil, fmt.Errorf("load Server client certificate: %w", err)
	}
	caPEM, err := os.ReadFile(config.CAPath)
	if err != nil {
		return nil, fmt.Errorf("read Agent CA: %w", err)
	}
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(caPEM) {
		return nil, fmt.Errorf("parse Agent CA %q", config.CAPath)
	}
	tlsConfig := &tls.Config{
		Certificates: []tls.Certificate{certificate}, MinVersion: tls.VersionTLS12,
		// Dynamic Agent Pod IPs are intentionally not certificate identities.
		// VerifyPeerCertificate performs ordinary CA/ServerAuth verification and
		// then requires the fixed Agent URI SAN on the verified leaf.
		InsecureSkipVerify: true,
		VerifyPeerCertificate: func(rawCertificates [][]byte, _ [][]*x509.Certificate) error {
			if len(rawCertificates) == 0 {
				return fmt.Errorf("Agent provided no certificate")
			}
			leaf, err := x509.ParseCertificate(rawCertificates[0])
			if err != nil {
				return fmt.Errorf("parse Agent certificate: %w", err)
			}
			intermediates := x509.NewCertPool()
			for _, der := range rawCertificates[1:] {
				certificate, err := x509.ParseCertificate(der)
				if err != nil {
					return fmt.Errorf("parse Agent intermediate certificate: %w", err)
				}
				intermediates.AddCert(certificate)
			}
			chains, err := leaf.Verify(x509.VerifyOptions{
				Roots: roots, Intermediates: intermediates, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
			})
			if err != nil {
				return fmt.Errorf("verify Agent certificate chain: %w", err)
			}
			if len(chains) == 0 || len(chains[0]) == 0 {
				return fmt.Errorf("Agent certificate has no verified chain")
			}
			return agentrpc.VerifyURI(chains[0][0], agentrpc.AgentURI)
		},
	}
	port := config.Port
	if port == 0 {
		port = DefaultAgentPort
	}
	if port < 1 || port > 65535 {
		return nil, fmt.Errorf("invalid Agent port %d", port)
	}
	version := config.Version
	if version == "" {
		version = "dev"
	}
	return &grpcAgentClient{tlsConfig: tlsConfig, port: port, metrics: config.Metrics, version: version}, nil
}

func (c *grpcAgentClient) Capture(ctx context.Context, podIP string, request capture.Request, registrars ...AgentStopRegistrar) (AgentStream, error) {
	if err := capture.ValidateRequest(request); err != nil {
		return AgentStream{}, err
	}
	if request.SnapLen < 0 || uint64(request.SnapLen) > math.MaxUint32 {
		return AgentStream{}, fmt.Errorf("snapLen %d exceeds protobuf uint32", request.SnapLen)
	}
	if podIP == "" {
		return AgentStream{}, fmt.Errorf("Agent Pod IP is required")
	}
	streamContext, cancel := context.WithCancel(ctx)
	connection, err := grpc.NewClient(
		net.JoinHostPort(podIP, strconv.Itoa(c.port)),
		grpc.WithTransportCredentials(credentials.NewTLS(c.tlsConfig.Clone())),
	)
	if err != nil {
		cancel()
		return AgentStream{}, fmt.Errorf("create Agent connection: %w", err)
	}
	agentClient := agentv1.NewAgentClient(connection)
	hostInfo, err := agentClient.GetInfo(streamContext, &agentv1.GetInfoRequest{})
	if err != nil {
		cancel()
		_ = connection.Close()
		return AgentStream{}, fmt.Errorf("negotiate Agent compatibility: %w", err)
	}
	if hostInfo == nil || !compatibleAgentVersions(c.version, hostInfo.Version) {
		agentVersion := ""
		if hostInfo != nil {
			agentVersion = hostInfo.Version
		}
		cancel()
		_ = connection.Close()
		return AgentStream{}, &AgentCompatibilityError{ServerVersion: c.version, AgentVersion: agentVersion}
	}
	protoRequest := requestToProto(request, time.Now())
	var stopOnce sync.Once
	var stopResult error
	var pumpMu sync.Mutex
	var pumpDone chan struct{}
	stopping := false
	stop := func(stopContext context.Context) error {
		stopOnce.Do(func() {
			stopResult = c.stopCapture(stopContext, podIP, request)
			pumpMu.Lock()
			done := pumpDone
			if done == nil {
				// Capture has not started a pump, so there is no terminal receive to
				// await. Record this before cancellation to keep Info setup from
				// starting a pump after controlled teardown.
				stopping = true
			}
			pumpMu.Unlock()
			if stopResult == nil && done != nil {
				// StopCapture acknowledges engine release, not client observation of
				// the Capture RPC's terminal status. Let the pump publish that status
				// before local cancellation can replace it with context.Canceled.
				select {
				case <-done:
				case <-stopContext.Done():
					stopResult = fmt.Errorf("wait for Agent terminal stream result: %w (transport delivery unknown)", stopContext.Err())
				}
			}
			cancel()
			_ = connection.Close()
		})
		return stopResult
	}
	if len(registrars) > 0 && registrars[0] != nil {
		registrars[0](stop)
	}
	failAfterIssuance := func(captureErr error) (AgentStream, error) {
		stopContext, stopCancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer stopCancel()
		if stopErr := stop(stopContext); stopErr != nil {
			captureErr = errors.Join(captureErr, stopErr)
		}
		return AgentStream{Stop: stop}, captureErr
	}
	rpcStream, err := agentClient.Capture(streamContext, protoRequest)
	if err != nil {
		return failAfterIssuance(fmt.Errorf("start Agent capture: %w", err))
	}
	first, err := rpcStream.Recv()
	if err != nil {
		return failAfterIssuance(fmt.Errorf("receive initial Agent Info: %w", err))
	}
	if first == nil || first.GetInfo() == nil {
		return failAfterIssuance(fmt.Errorf("first Agent capture event must be Info"))
	}
	info := infoFromProto(first.GetInfo())
	packets := make(chan capture.Packet, 256)
	stats := make(chan capture.Stats, 16)
	errorsChannel := make(chan error, 1)
	pumpCompletion := make(chan struct{})
	pumpMu.Lock()
	if stopping {
		pumpMu.Unlock()
		return failAfterIssuance(fmt.Errorf("receive initial Agent Info: controlled stop completed: %w", context.Canceled))
	}
	pumpDone = pumpCompletion
	go func() {
		defer close(pumpCompletion)
		pumpAgentStream(streamContext, cancel, connection, rpcStream, request, packets, stats, errorsChannel, c.metrics)
	}()
	pumpMu.Unlock()
	return AgentStream{Info: info, Packets: packets, Stats: stats, Err: errorsChannel, Stop: stop}, nil
}

func (c *grpcAgentClient) stopCapture(ctx context.Context, podIP string, request capture.Request) error {
	connection, err := grpc.NewClient(
		net.JoinHostPort(podIP, strconv.Itoa(c.port)),
		grpc.WithTransportCredentials(credentials.NewTLS(c.tlsConfig.Clone())),
	)
	if err != nil {
		return fmt.Errorf("create Agent stop connection: %w", err)
	}
	defer connection.Close()
	_, err = agentv1.NewAgentClient(connection).StopCapture(ctx, &agentv1.StopCaptureRequest{SessionId: request.SessionID, Generation: request.Generation})
	if err != nil {
		return fmt.Errorf("acknowledge Agent capture stop: %w", err)
	}
	return nil
}

func contextCancellationOnly(err error) bool {
	if err == nil {
		return false
	}
	if joined, ok := err.(interface{ Unwrap() []error }); ok {
		children := joined.Unwrap()
		if len(children) == 0 {
			return false
		}
		for _, child := range children {
			if !contextCancellationOnly(child) {
				return false
			}
		}
		return true
	}
	if wrapped, ok := err.(interface{ Unwrap() error }); ok {
		return contextCancellationOnly(wrapped.Unwrap())
	}
	return err == context.Canceled || err == context.DeadlineExceeded
}

func expectedAgentCancellation(err error) bool {
	if err == nil || strings.Contains(err.Error(), "transport delivery unknown") {
		return false
	}
	if contextCancellationOnly(err) {
		return true
	}
	var grpcError interface{ GRPCStatus() *status.Status }
	if !errors.As(err, &grpcError) || grpcError.GRPCStatus() == nil {
		return false
	}
	terminal := grpcError.GRPCStatus()
	if terminal.Code() != codes.Canceled && terminal.Code() != codes.DeadlineExceeded {
		return false
	}
	// The Agent uses these canonical messages only after its finish path has
	// accounted for discarded delivery. Other canceled RPC/protocol results are
	// not proof that every captured packet reached the controller.
	return terminal.Message() == context.Canceled.Error() || terminal.Message() == context.DeadlineExceeded.Error()
}

func pumpAgentStream(
	ctx context.Context, cancel context.CancelFunc, connection *grpc.ClientConn,
	stream grpc.ServerStreamingClient[agentv1.CaptureEvent], request capture.Request,
	packets chan<- capture.Packet, stats chan<- capture.Stats, errorsChannel chan<- error,
	metrics AgentStreamMetrics,
) {
	var terminalErr error
	var previousStats capture.Stats
	havePreviousStats := false
	defer func() {
		cancel()
		closeErr := connection.Close()
		if terminalErr == nil && closeErr != nil && ctx.Err() == nil {
			terminalErr = fmt.Errorf("close Agent connection: %w", closeErr)
		}
		if terminalErr != nil {
			errorsChannel <- terminalErr
		}
		close(packets)
		close(stats)
		close(errorsChannel)
	}()
	for {
		event, err := stream.Recv()
		if err != nil {
			code := status.Code(err)
			cancellation := err == io.EOF || code == codes.Canceled || code == codes.DeadlineExceeded
			if ctx.Err() != nil && cancellation && expectedAgentCancellation(err) {
				terminalErr = ctx.Err()
			} else if err != io.EOF {
				// A real terminal RPC result is more precise than a concurrent
				// caller cancellation and must remain visible to reconciliation.
				terminalErr = fmt.Errorf("receive Agent capture event: %w", err)
			}
			return
		}
		if event == nil {
			terminalErr = fmt.Errorf("Agent sent an empty capture event")
			return
		}
		switch payload := event.Payload.(type) {
		case *agentv1.CaptureEvent_Info:
			terminalErr = fmt.Errorf("Agent sent duplicate Info")
			return
		case *agentv1.CaptureEvent_Batch:
			if payload.Batch == nil {
				terminalErr = fmt.Errorf("Agent sent a nil packet batch")
				return
			}
			for _, protoPacket := range payload.Batch.Packets {
				if protoPacket == nil {
					terminalErr = fmt.Errorf("Agent sent a nil packet")
					return
				}
				if protoPacket.SessionId != request.SessionID || protoPacket.Generation != request.Generation {
					terminalErr = fmt.Errorf(
						"Agent packet identity mismatch: got Session %q generation %d, want %q generation %d",
						protoPacket.SessionId, protoPacket.Generation, request.SessionID, request.Generation,
					)
					return
				}
				if protoPacket.LinkType > math.MaxUint16 {
					terminalErr = fmt.Errorf("Agent packet link type %d exceeds uint16", protoPacket.LinkType)
					return
				}
				packet := capture.Packet{
					SessionID: protoPacket.SessionId, Generation: protoPacket.Generation, Sequence: protoPacket.Sequence,
					Timestamp: time.Unix(0, protoPacket.TimestampNs).UTC(), LinkType: uint16(protoPacket.LinkType),
					Direction: capture.Direction(protoPacket.Direction), OriginalLength: protoPacket.OriginalLength,
					Data: append([]byte(nil), protoPacket.CapturedBytes...),
				}
				select {
				case packets <- packet:
					if metrics != nil {
						metrics.AgentPackets(string(request.Mode), 1)
					}
				case <-ctx.Done():
					terminalErr = ctx.Err()
					return
				}
			}
		case *agentv1.CaptureEvent_Stats:
			if payload.Stats == nil {
				terminalErr = fmt.Errorf("Agent sent nil Stats")
				return
			}
			converted := capture.Stats{
				Received: payload.Stats.Received, Sent: payload.Stats.Sent,
				RateDropped: payload.Stats.RateDropped, RingBufferDropped: payload.Stats.RingBufferDropped,
				QueueDropped:      payload.Stats.QueueDropped,
				PacketRateDropped: payload.Stats.PacketRateDropped, ByteRateDropped: payload.Stats.ByteRateDropped,
			}
			if metrics != nil {
				previous := capture.Stats{}
				if havePreviousStats {
					previous = previousStats
				}
				for reason, delta := range map[string]uint64{
					"rate":        counterDelta(previous.RateDropped, converted.RateDropped),
					"ring_buffer": counterDelta(previous.RingBufferDropped, converted.RingBufferDropped),
					"queue":       counterDelta(previous.QueueDropped, converted.QueueDropped),
					"rate_packet": counterDelta(previous.PacketRateDropped, converted.PacketRateDropped),
					"rate_byte":   counterDelta(previous.ByteRateDropped, converted.ByteRateDropped),
				} {
					metrics.AgentDropped(reason, delta)
				}
			}
			previousStats = converted
			havePreviousStats = true
			select {
			case stats <- converted:
			case <-ctx.Done():
				terminalErr = ctx.Err()
				return
			}
		default:
			terminalErr = fmt.Errorf("Agent sent an event with no payload")
			return
		}
	}
}

func compatibleAgentVersions(server, agent string) bool {
	if server == "" || agent == "" {
		return false
	}
	if server == agent {
		return true
	}
	serverMajor, serverOK := releaseMajor(server)
	agentMajor, agentOK := releaseMajor(agent)
	return serverOK && agentOK && serverMajor == agentMajor
}

func releaseMajor(version string) (string, bool) {
	version = strings.TrimPrefix(strings.TrimSpace(version), "v")
	major, _, found := strings.Cut(version, ".")
	if !found || major == "" {
		return "", false
	}
	for _, r := range major {
		if r < '0' || r > '9' {
			return "", false
		}
	}
	return major, true
}

func counterDelta(previous, current uint64) uint64 {
	if current < previous {
		return 0
	}
	return current - previous
}

func requestToProto(request capture.Request, issuedAt time.Time) *agentv1.CaptureRequest {
	return &agentv1.CaptureRequest{
		SessionId: request.SessionID, Generation: request.Generation, PodUid: request.PodUID,
		StartDeadline: timestamppb.New(issuedAt.Add(captureStartRequestTTL)),
		ContainerId:   request.ContainerID, Mode: string(request.Mode), Interface: request.Interface,
		Filter: &agentv1.Filter{
			Protocols:        append([]string(nil), request.Filter.Protocols...),
			SourceCidrs:      append([]string(nil), request.Filter.SourceCIDRs...),
			DestinationCidrs: append([]string(nil), request.Filter.DestinationCIDRs...),
			SourcePorts:      portRangesToProto(request.Filter.SourcePorts),
			DestinationPorts: portRangesToProto(request.Filter.DestinationPorts),
		},
		BpfFilter: request.BPFFilter, SnapLen: uint32(request.SnapLen),
		MaxPacketsPerSecond: request.MaxPacketsPerSecond, MaxBytesPerSecond: request.MaxBytesPerSecond,
		HostNetwork: request.HostNetwork, ConfigurationVersion: request.ConfigurationVersion,
	}
}

func portRangesToProto(ranges []capture.PortRange) []*agentv1.PortRange {
	converted := make([]*agentv1.PortRange, len(ranges))
	for i, value := range ranges {
		converted[i] = &agentv1.PortRange{First: uint32(value.First), Last: uint32(value.Last)}
	}
	return converted
}

func infoFromProto(info *agentv1.Info) capture.Info {
	return capture.Info{
		Mode: capture.Mode(info.Mode), LinkType: uint16(info.LinkType), HostInterface: info.HostInterface,
		FallbackReason: info.FallbackReason,
	}
}
