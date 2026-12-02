package rpc

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	agentv1 "github.com/kubenetworks/kubecap/api/agent/v1"
	"github.com/kubenetworks/kubecap/internal/capture"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/status"
	"google.golang.org/grpc/test/bufconn"
	"google.golang.org/protobuf/types/known/timestamppb"
)

type fakeEngine struct{}

func (fakeEngine) Run(ctx context.Context, r capture.Request, out chan<- capture.Event) error {
	out <- capture.Event{Info: &capture.Info{Mode: capture.ModeLibpcap, LinkType: 1}}
	out <- capture.Event{Packet: &capture.Packet{SessionID: r.SessionID, Generation: r.Generation, Sequence: 1, Data: []byte{1, 2}}}
	<-ctx.Done()
	return ctx.Err()
}

func TestCaptureStreamsAndCancels(t *testing.T) {
	client, cleanup := newBufconnClient(t, &Service{Engine: fakeEngine{}})
	defer cleanup()
	ctx, cancel := context.WithCancel(context.Background())
	stream, err := client.Capture(ctx, validProtoRequest())
	if err != nil {
		t.Fatal(err)
	}
	first, err := stream.Recv()
	if err != nil || first.GetInfo() == nil {
		t.Fatalf("first=%v err=%v", first, err)
	}
	second, err := stream.Recv()
	if err != nil || len(second.GetBatch().GetPackets()) != 1 {
		t.Fatalf("second=%v err=%v", second, err)
	}
	cancel()
	if _, err := stream.Recv(); err == nil {
		t.Fatal("expected cancellation")
	}
}

type engineFunc func(context.Context, capture.Request, chan<- capture.Event) error

func (f engineFunc) Run(ctx context.Context, req capture.Request, out chan<- capture.Event) error {
	return f(ctx, req, out)
}

type hostInfoFunc func(context.Context) (capture.HostInfo, error)

func (f hostInfoFunc) HostInfo(ctx context.Context) (capture.HostInfo, error) {
	return f(ctx)
}

func TestGetInfo(t *testing.T) {
	want := capture.HostInfo{
		Version:      "v1.2.3",
		Node:         "worker-1",
		Kernel:       "6.8.0",
		Architecture: "arm64",
		BTF:          true,
		EBPF:         true,
		Libpcap:      true,
	}
	client, cleanup := newBufconnClient(t, &Service{Host: hostInfoFunc(func(context.Context) (capture.HostInfo, error) {
		return want, nil
	})})
	defer cleanup()
	got, err := client.GetInfo(context.Background(), &agentv1.GetInfoRequest{})
	if err != nil {
		t.Fatal(err)
	}
	if got.Version != want.Version || got.Node != want.Node || got.Kernel != want.Kernel ||
		got.Architecture != want.Architecture || got.Btf != want.BTF || got.Ebpf != want.EBPF || got.Libpcap != want.Libpcap {
		t.Fatalf("GetInfo() = %v, want fields from %#v", got, want)
	}
}

func TestGetInfoProviderFailureIsUnavailable(t *testing.T) {
	client, cleanup := newBufconnClient(t, &Service{Host: hostInfoFunc(func(context.Context) (capture.HostInfo, error) {
		return capture.HostInfo{}, errors.New("host unavailable")
	})})
	defer cleanup()
	_, err := client.GetInfo(context.Background(), &agentv1.GetInfoRequest{})
	if status.Code(err) != codes.Unavailable {
		t.Fatalf("GetInfo() error = %v, want Unavailable", err)
	}
}

func TestCaptureRejectsMalformedRequestWithoutStartingEngine(t *testing.T) {
	var runs atomic.Int32
	client, cleanup := newBufconnClient(t, &Service{Engine: engineFunc(func(context.Context, capture.Request, chan<- capture.Event) error {
		runs.Add(1)
		return nil
	})})
	defer cleanup()
	stream, err := client.Capture(context.Background(), &agentv1.CaptureRequest{})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := stream.Recv(); status.Code(err) != codes.InvalidArgument {
		t.Fatalf("Capture Recv() error = %v, want InvalidArgument", err)
	}
	if runs.Load() != 0 {
		t.Fatal("engine ran for malformed request")
	}
}

func TestCaptureRejectsInvalidModeWithoutStartingEngine(t *testing.T) {
	var runs atomic.Int32
	client, cleanup := newBufconnClient(t, &Service{Engine: engineFunc(func(context.Context, capture.Request, chan<- capture.Event) error {
		runs.Add(1)
		return nil
	})})
	defer cleanup()
	req := validProtoRequest()
	req.Mode = "invalid"
	stream, err := client.Capture(context.Background(), req)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := stream.Recv(); status.Code(err) != codes.InvalidArgument {
		t.Fatalf("Capture Recv() error = %v, want InvalidArgument", err)
	}
	if runs.Load() != 0 {
		t.Fatal("engine ran for invalid capture mode")
	}
}

func TestCapturePreservesEventOrderingAndStats(t *testing.T) {
	client, cleanup := newBufconnClient(t, &Service{Engine: engineFunc(func(_ context.Context, req capture.Request, out chan<- capture.Event) error {
		out <- capture.Event{Info: &capture.Info{Mode: capture.ModeEBPF, LinkType: 1}}
		out <- capture.Event{Packet: &capture.Packet{SessionID: req.SessionID, Generation: req.Generation, Sequence: 1}}
		out <- capture.Event{Packet: &capture.Packet{SessionID: req.SessionID, Generation: req.Generation, Sequence: 2}}
		out <- capture.Event{Stats: &capture.Stats{Received: 2, Sent: 2}}
		return nil
	})})
	defer cleanup()
	stream, err := client.Capture(context.Background(), validProtoRequest())
	if err != nil {
		t.Fatal(err)
	}
	info, err := stream.Recv()
	if err != nil || info.GetInfo() == nil {
		t.Fatalf("Info event = %v, err = %v", info, err)
	}
	batch, err := stream.Recv()
	if err != nil || len(batch.GetBatch().GetPackets()) != 2 {
		t.Fatalf("batch event = %v, err = %v", batch, err)
	}
	stats, err := stream.Recv()
	if err != nil || stats.GetStats().GetReceived() != 2 {
		t.Fatalf("Stats event = %v, err = %v", stats, err)
	}
	if _, err := stream.Recv(); !errors.Is(err, io.EOF) {
		t.Fatalf("terminal Recv() error = %v, want EOF", err)
	}
}

func TestCaptureRequiresInfoHandshake(t *testing.T) {
	info := capture.Event{Info: &capture.Info{Mode: capture.ModeEBPF, LinkType: 1}}
	tests := []struct {
		name   string
		events []capture.Event
	}{
		{name: "packet before Info", events: []capture.Event{{Packet: &capture.Packet{Sequence: 1}}}},
		{name: "Stats before Info", events: []capture.Event{{Stats: &capture.Stats{Received: 1}}}},
		{name: "empty event before Info", events: []capture.Event{{}}},
		{name: "Info combined with packet", events: []capture.Event{{Info: &capture.Info{Mode: capture.ModeEBPF}, Packet: &capture.Packet{Sequence: 1}}}},
		{name: "duplicate Info", events: []capture.Event{info, info}},
		{name: "clean completion without Info"},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			service := Service{Engine: engineFunc(func(_ context.Context, _ capture.Request, out chan<- capture.Event) error {
				for _, event := range test.events {
					out <- event
				}
				return nil
			})}
			stream := &directCaptureStream{ctx: context.Background(), send: func(*agentv1.CaptureEvent) error { return nil }}
			if err := service.Capture(validProtoRequest(), stream); status.Code(err) != codes.Internal {
				t.Fatalf("Capture() error = %v, want Internal", err)
			}
		})
	}
}

func TestCaptureBatchesAt256Packets(t *testing.T) {
	client, cleanup := newBufconnClient(t, &Service{Engine: engineFunc(func(_ context.Context, req capture.Request, out chan<- capture.Event) error {
		out <- capture.Event{Info: &capture.Info{Mode: capture.ModeEBPF, LinkType: 1}}
		for sequence := uint64(1); sequence <= 257; sequence++ {
			out <- capture.Event{Packet: &capture.Packet{SessionID: req.SessionID, Generation: req.Generation, Sequence: sequence}}
		}
		return nil
	})})
	defer cleanup()
	stream, err := client.Capture(context.Background(), validProtoRequest())
	if err != nil {
		t.Fatal(err)
	}
	info, err := stream.Recv()
	if err != nil || info.GetInfo() == nil {
		t.Fatalf("Info event = %v, err = %v", info, err)
	}
	first, err := stream.Recv()
	if err != nil || len(first.GetBatch().GetPackets()) != 256 {
		t.Fatalf("first batch = %v, err = %v", first, err)
	}
	second, err := stream.Recv()
	if err != nil || len(second.GetBatch().GetPackets()) != 1 {
		t.Fatalf("second batch = %v, err = %v", second, err)
	}
	if _, err := stream.Recv(); !errors.Is(err, io.EOF) {
		t.Fatalf("terminal Recv() error = %v, want EOF", err)
	}
}

func TestCaptureFlushesHeldPartialBatchOnTicker(t *testing.T) {
	releaseEngine := make(chan struct{})
	client, cleanup := newBufconnClient(t, &Service{Engine: engineFunc(func(ctx context.Context, req capture.Request, out chan<- capture.Event) error {
		out <- capture.Event{Info: &capture.Info{Mode: capture.ModeEBPF, LinkType: 1}}
		out <- capture.Event{Packet: &capture.Packet{SessionID: req.SessionID, Generation: req.Generation, Sequence: 1}}
		select {
		case <-releaseEngine:
			return nil
		case <-ctx.Done():
			return ctx.Err()
		}
	})})
	defer cleanup()
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	stream, err := client.Capture(ctx, validProtoRequest())
	if err != nil {
		t.Fatal(err)
	}
	info, err := stream.Recv()
	if err != nil || info.GetInfo() == nil {
		t.Fatalf("Info event = %v, err = %v", info, err)
	}
	started := time.Now()
	event, err := stream.Recv()
	if err != nil {
		t.Fatalf("held partial batch did not flush before the bounded deadline: %v", err)
	}
	if len(event.GetBatch().GetPackets()) != 1 {
		t.Fatalf("ticker event = %v, want one-packet batch", event)
	}
	if elapsed := time.Since(started); elapsed >= 2*time.Second {
		t.Fatalf("partial batch flush took %v, want less than two seconds", elapsed)
	}
	close(releaseEngine)
	if _, err := stream.Recv(); !errors.Is(err, io.EOF) {
		t.Fatalf("terminal Recv() error = %v, want EOF", err)
	}
}

func TestCapturePropagatesEngineError(t *testing.T) {
	client, cleanup := newBufconnClient(t, &Service{Engine: engineFunc(func(context.Context, capture.Request, chan<- capture.Event) error {
		return errors.New("capture failed")
	})})
	defer cleanup()
	stream, err := client.Capture(context.Background(), validProtoRequest())
	if err != nil {
		t.Fatal(err)
	}
	_, err = stream.Recv()
	if status.Code(err) != codes.Internal || !strings.Contains(err.Error(), "capture failed") {
		t.Fatalf("Capture Recv() error = %v, want Internal preserving engine error", err)
	}
}

func TestCaptureCancellationStopsEngine(t *testing.T) {
	started := make(chan struct{})
	stopped := make(chan struct{})
	client, cleanup := newBufconnClient(t, &Service{Engine: engineFunc(func(ctx context.Context, _ capture.Request, _ chan<- capture.Event) error {
		close(started)
		<-ctx.Done()
		close(stopped)
		return ctx.Err()
	})})
	defer cleanup()
	ctx, cancel := context.WithCancel(context.Background())
	stream, err := client.Capture(ctx, validProtoRequest())
	if err != nil {
		t.Fatal(err)
	}
	select {
	case <-started:
	case <-time.After(time.Second):
		t.Fatal("engine did not start")
	}
	cancel()
	if _, err := stream.Recv(); status.Code(err) != codes.Canceled {
		t.Fatalf("Capture Recv() error = %v, want Canceled", err)
	}
	select {
	case <-stopped:
	case <-time.After(time.Second):
		t.Fatal("engine did not observe cancellation")
	}
}

type directCaptureStream struct {
	grpc.ServerStream
	ctx  context.Context
	send func(*agentv1.CaptureEvent) error
}

func (s *directCaptureStream) Context() context.Context { return s.ctx }
func (s *directCaptureStream) Send(event *agentv1.CaptureEvent) error {
	return s.send(event)
}

func TestCaptureEngineOriginatedCancellationIsInternal(t *testing.T) {
	tests := []struct {
		name string
		err  error
	}{
		{name: "canceled", err: context.Canceled},
		{name: "wrapped canceled", err: fmt.Errorf("engine stopped: %w", context.Canceled)},
		{name: "deadline exceeded", err: context.DeadlineExceeded},
		{name: "wrapped deadline exceeded", err: fmt.Errorf("engine stopped: %w", context.DeadlineExceeded)},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			service := Service{Engine: engineFunc(func(context.Context, capture.Request, chan<- capture.Event) error {
				return test.err
			})}
			stream := &directCaptureStream{ctx: context.Background(), send: func(*agentv1.CaptureEvent) error { return nil }}
			err := service.Capture(validProtoRequest(), stream)
			if status.Code(err) != codes.Internal {
				t.Fatalf("Capture() error = %v, want Internal", err)
			}
		})
	}
}

func TestCaptureStreamCancellationUsesContextStatus(t *testing.T) {
	tests := []struct {
		name string
		code codes.Code
		ctx  func() (context.Context, context.CancelFunc)
	}{
		{name: "canceled", code: codes.Canceled, ctx: func() (context.Context, context.CancelFunc) {
			return context.WithCancel(context.Background())
		}},
		{name: "deadline exceeded", code: codes.DeadlineExceeded, ctx: func() (context.Context, context.CancelFunc) {
			return context.WithDeadline(context.Background(), time.Now().Add(-time.Second))
		}},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			ctx, cancel := test.ctx()
			cancel()
			service := Service{Engine: engineFunc(func(ctx context.Context, _ capture.Request, _ chan<- capture.Event) error {
				<-ctx.Done()
				return fmt.Errorf("engine stopped: %w", ctx.Err())
			})}
			stream := &directCaptureStream{ctx: ctx, send: func(*agentv1.CaptureEvent) error { return nil }}
			if err := service.Capture(validProtoRequest(), stream); status.Code(err) != test.code {
				t.Fatalf("Capture() error = %v, want %v", err, test.code)
			}
		})
	}
}

func TestCaptureNormalizesMismatchedEngineCancellation(t *testing.T) {
	tests := []struct {
		name      string
		code      codes.Code
		ctx       func() (context.Context, context.CancelFunc)
		engineErr error
	}{
		{name: "canceled stream with engine deadline", code: codes.Canceled, ctx: func() (context.Context, context.CancelFunc) {
			return context.WithCancel(context.Background())
		}, engineErr: context.DeadlineExceeded},
		{name: "deadlined stream with engine cancellation", code: codes.DeadlineExceeded, ctx: func() (context.Context, context.CancelFunc) {
			return context.WithDeadline(context.Background(), time.Now().Add(-time.Second))
		}, engineErr: context.Canceled},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			ctx, cancel := test.ctx()
			cancel()
			service := Service{Engine: engineFunc(func(ctx context.Context, _ capture.Request, _ chan<- capture.Event) error {
				<-ctx.Done()
				return fmt.Errorf("engine stopped: %w", test.engineErr)
			})}
			stream := &directCaptureStream{ctx: ctx, send: func(*agentv1.CaptureEvent) error { return nil }}
			if err := service.Capture(validProtoRequest(), stream); status.Code(err) != test.code {
				t.Fatalf("Capture() error = %v, want %v", err, test.code)
			}
		})
	}
}

func TestCaptureCancellationPreservesEngineFailure(t *testing.T) {
	started := make(chan struct{})
	cleanupErr := errors.New("detach filter failed")
	service := Service{Engine: engineFunc(func(ctx context.Context, _ capture.Request, _ chan<- capture.Event) error {
		close(started)
		<-ctx.Done()
		return fmt.Errorf("capture stopped: %w", errors.Join(ctx.Err(), cleanupErr))
	})}
	ctx, cancel := context.WithCancel(context.Background())
	stream := &directCaptureStream{ctx: ctx, send: func(*agentv1.CaptureEvent) error { return nil }}
	result := make(chan error, 1)
	go func() { result <- service.Capture(validProtoRequest(), stream) }()
	<-started
	cancel()
	select {
	case err := <-result:
		if status.Code(err) != codes.Internal || !strings.Contains(err.Error(), cleanupErr.Error()) {
			t.Fatalf("Capture() error = %v, want Internal containing cleanup failure", err)
		}
	case <-time.After(time.Second):
		t.Fatal("Capture did not finish after cancellation")
	}
}

func TestCaptureSendFailuresWaitForAndReportCleanup(t *testing.T) {
	tests := []struct {
		name      string
		allowInfo bool
		event     func(*capture.Request) []capture.Event
	}{
		{name: "direct Info send", event: func(req *capture.Request) []capture.Event {
			return []capture.Event{{Info: &capture.Info{Mode: capture.ModeEBPF}}}
		}},
		{name: "partial batch flush", allowInfo: true, event: func(req *capture.Request) []capture.Event {
			return []capture.Event{
				{Info: &capture.Info{Mode: capture.ModeEBPF}},
				{Packet: &capture.Packet{SessionID: req.SessionID, Generation: req.Generation, Sequence: 1}},
				{Stats: &capture.Stats{Received: 1}},
			}
		}},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			cleanupStarted := make(chan struct{})
			releaseCleanup := make(chan struct{})
			cleanupErr := errors.New("cleanup failed")
			service := Service{Engine: engineFunc(func(ctx context.Context, req capture.Request, out chan<- capture.Event) error {
				for _, event := range test.event(&req) {
					out <- event
				}
				<-ctx.Done()
				close(cleanupStarted)
				<-releaseCleanup
				return fmt.Errorf("capture stopped: %w", errors.Join(ctx.Err(), cleanupErr))
			})}
			sendErr := status.Error(codes.Unavailable, "send failed")
			stream := &directCaptureStream{ctx: context.Background(), send: func(event *agentv1.CaptureEvent) error {
				if test.allowInfo && event.GetInfo() != nil {
					return nil
				}
				return sendErr
			}}
			result := make(chan error, 1)
			go func() { result <- service.Capture(validProtoRequest(), stream) }()
			select {
			case <-cleanupStarted:
			case <-time.After(time.Second):
				t.Fatal("engine did not begin cleanup after send failure")
			}
			select {
			case err := <-result:
				t.Fatalf("Capture returned before engine cleanup: %v", err)
			case <-time.After(100 * time.Millisecond):
			}
			close(releaseCleanup)
			select {
			case err := <-result:
				if !strings.Contains(err.Error(), "send failed") || !strings.Contains(err.Error(), cleanupErr.Error()) {
					t.Fatalf("Capture() error = %v, want joined send and cleanup failures", err)
				}
			case <-time.After(time.Second):
				t.Fatal("Capture did not return after engine cleanup")
			}
		})
	}
}

func TestNewServerAcceptsFixedServerURIClientCertificate(t *testing.T) {
	pki := newTestPKI(t)
	err := callGetInfoWithTLS(t, pki, &pki.validClient)
	if err != nil {
		t.Fatalf("client with %q URI was rejected: %v", ServerURI, err)
	}
}

func TestNewServerRejectsWrongURIClientCertificate(t *testing.T) {
	pki := newTestPKI(t)
	err := callGetInfoWithTLS(t, pki, &pki.wrongURIClient)
	if status.Code(err) != codes.Unavailable {
		t.Fatalf("wrong-URI client error = %v, want Unavailable", err)
	}
}

func TestNewServerRequiresClientCertificate(t *testing.T) {
	pki := newTestPKI(t)
	err := callGetInfoWithTLS(t, pki, nil)
	if status.Code(err) != codes.Unavailable {
		t.Fatalf("client without certificate error = %v, want Unavailable", err)
	}
}

func TestAgentURIVerificationRejectsWrongAndMissingIdentity(t *testing.T) {
	pki := newTestPKI(t)
	tests := []struct {
		name              string
		certPath, keyPath string
		wantCode          codes.Code
	}{
		{name: "correct Agent URI", certPath: pki.serverCertPath, keyPath: pki.serverKeyPath},
		{name: "wrong Agent URI", certPath: pki.wrongURIServerCertPath, keyPath: pki.wrongURIServerKeyPath, wantCode: codes.Unavailable},
		{name: "missing Agent URI", certPath: pki.missingURIServerCertPath, keyPath: pki.missingURIServerKeyPath, wantCode: codes.Unavailable},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			err := callGetInfoWithAgentURIVerification(t, pki, test.certPath, test.keyPath)
			if status.Code(err) != test.wantCode {
				t.Fatalf("GetInfo() error = %v, want code %v", err, test.wantCode)
			}
		})
	}
}

type testPKI struct {
	caPath, serverCertPath, serverKeyPath             string
	wrongURIServerCertPath, wrongURIServerKeyPath     string
	missingURIServerCertPath, missingURIServerKeyPath string
	roots                                             *x509.CertPool
	validClient, wrongURIClient                       tls.Certificate
}

func newTestPKI(t *testing.T) testPKI {
	t.Helper()
	directory := t.TempDir()
	caPublic, caPrivate, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	caTemplate := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "KubeCAP test CA"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign | x509.KeyUsageDigitalSignature,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTemplate, caTemplate, caPublic, caPrivate)
	if err != nil {
		t.Fatal(err)
	}
	ca, err := x509.ParseCertificate(caDER)
	if err != nil {
		t.Fatal(err)
	}
	caPath := filepath.Join(directory, "ca.crt")
	writePEM(t, caPath, "CERTIFICATE", caDER)

	agentURI, err := url.Parse("spiffe://kubecap/agent")
	if err != nil {
		t.Fatal(err)
	}
	serverCertPath := filepath.Join(directory, "server.crt")
	serverKeyPath := filepath.Join(directory, "server.key")
	issueTestCertificate(t, ca, caPrivate, serverCertPath, serverKeyPath, &x509.Certificate{
		SerialNumber: big.NewInt(2),
		Subject:      pkix.Name{CommonName: "agent"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		DNSNames:     []string{"localhost"},
		URIs:         []*url.URL{agentURI},
	})
	wrongAgentURI, err := url.Parse("spiffe://kubecap/not-agent")
	if err != nil {
		t.Fatal(err)
	}
	wrongURIServerCertPath := filepath.Join(directory, "wrong-uri-server.crt")
	wrongURIServerKeyPath := filepath.Join(directory, "wrong-uri-server.key")
	issueTestCertificate(t, ca, caPrivate, wrongURIServerCertPath, wrongURIServerKeyPath, &x509.Certificate{
		SerialNumber: big.NewInt(5),
		Subject:      pkix.Name{CommonName: "wrong URI agent"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		DNSNames:     []string{"localhost"},
		URIs:         []*url.URL{wrongAgentURI},
	})
	missingURIServerCertPath := filepath.Join(directory, "missing-uri-server.crt")
	missingURIServerKeyPath := filepath.Join(directory, "missing-uri-server.key")
	issueTestCertificate(t, ca, caPrivate, missingURIServerCertPath, missingURIServerKeyPath, &x509.Certificate{
		SerialNumber: big.NewInt(6),
		Subject:      pkix.Name{CommonName: "missing URI agent"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		DNSNames:     []string{"localhost"},
	})

	fixedURI, err := url.Parse("spiffe://kubecap/server")
	if err != nil {
		t.Fatal(err)
	}
	wrongURI, err := url.Parse("spiffe://kubecap/not-server")
	if err != nil {
		t.Fatal(err)
	}
	validClient := issueTestCertificate(t, ca, caPrivate, filepath.Join(directory, "valid-client.crt"), filepath.Join(directory, "valid-client.key"), &x509.Certificate{
		SerialNumber: big.NewInt(3),
		Subject:      pkix.Name{CommonName: "valid client"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
		URIs:         []*url.URL{fixedURI},
	})
	wrongURIClient := issueTestCertificate(t, ca, caPrivate, filepath.Join(directory, "wrong-client.crt"), filepath.Join(directory, "wrong-client.key"), &x509.Certificate{
		SerialNumber: big.NewInt(4),
		Subject:      pkix.Name{CommonName: "wrong URI client"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
		URIs:         []*url.URL{wrongURI},
	})
	roots := x509.NewCertPool()
	roots.AddCert(ca)
	return testPKI{
		caPath: caPath, serverCertPath: serverCertPath, serverKeyPath: serverKeyPath,
		wrongURIServerCertPath: wrongURIServerCertPath, wrongURIServerKeyPath: wrongURIServerKeyPath,
		missingURIServerCertPath: missingURIServerCertPath, missingURIServerKeyPath: missingURIServerKeyPath,
		roots: roots, validClient: validClient, wrongURIClient: wrongURIClient,
	}
}

func issueTestCertificate(t *testing.T, ca *x509.Certificate, caPrivate ed25519.PrivateKey, certPath, keyPath string, template *x509.Certificate) tls.Certificate {
	t.Helper()
	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.CreateCertificate(rand.Reader, template, ca, public, caPrivate)
	if err != nil {
		t.Fatal(err)
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(private)
	if err != nil {
		t.Fatal(err)
	}
	writePEM(t, certPath, "CERTIFICATE", der)
	writePEM(t, keyPath, "PRIVATE KEY", keyDER)
	certificate, err := tls.LoadX509KeyPair(certPath, keyPath)
	if err != nil {
		t.Fatal(err)
	}
	return certificate
}

func writePEM(t *testing.T, path, blockType string, der []byte) {
	t.Helper()
	if err := os.WriteFile(path, pem.EncodeToMemory(&pem.Block{Type: blockType, Bytes: der}), 0o600); err != nil {
		t.Fatal(err)
	}
}

func callGetInfoWithTLS(t *testing.T, pki testPKI, clientCertificate *tls.Certificate) error {
	t.Helper()
	return callGetInfoWithTLSVerification(t, pki, pki.serverCertPath, pki.serverKeyPath, clientCertificate, nil)
}

func callGetInfoWithAgentURIVerification(t *testing.T, pki testPKI, certPath, keyPath string) error {
	t.Helper()
	verify := func(_ [][]byte, verifiedChains [][]*x509.Certificate) error {
		if len(verifiedChains) == 0 || len(verifiedChains[0]) == 0 {
			return errors.New("missing verified Agent chain")
		}
		return VerifyURI(verifiedChains[0][0], AgentURI)
	}
	return callGetInfoWithTLSVerification(t, pki, certPath, keyPath, &pki.validClient, verify)
}

func callGetInfoWithTLSVerification(t *testing.T, pki testPKI, serverCertPath, serverKeyPath string, clientCertificate *tls.Certificate, verifyURI func([][]byte, [][]*x509.Certificate) error) error {
	t.Helper()
	service := &Service{Host: hostInfoFunc(func(context.Context) (capture.HostInfo, error) {
		return capture.HostInfo{Version: "test"}, nil
	})}
	server, err := NewServer(service, pki.caPath, serverCertPath, serverKeyPath)
	if err != nil {
		t.Fatal(err)
	}
	listener := bufconn.Listen(1024 * 1024)
	go func() {
		_ = server.Serve(listener)
	}()
	defer func() {
		server.Stop()
		_ = listener.Close()
	}()
	tlsConfig := &tls.Config{
		RootCAs:               pki.roots,
		ServerName:            "localhost",
		MinVersion:            tls.VersionTLS12,
		VerifyPeerCertificate: verifyURI,
	}
	if clientCertificate != nil {
		tlsConfig.Certificates = []tls.Certificate{*clientCertificate}
	}
	conn, err := grpc.NewClient(
		"passthrough:///bufconn",
		grpc.WithContextDialer(func(context.Context, string) (net.Conn, error) { return listener.Dial() }),
		grpc.WithTransportCredentials(credentials.NewTLS(tlsConfig)),
	)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	_, err = agentv1.NewAgentClient(conn).GetInfo(ctx, &agentv1.GetInfoRequest{})
	return err
}

func validProtoRequest() *agentv1.CaptureRequest {
	return &agentv1.CaptureRequest{
		SessionId:     "11111111-1111-1111-1111-111111111111",
		Generation:    7,
		StartDeadline: timestamppb.New(time.Now().Add(5 * time.Minute)),
		PodUid:        "22222222-2222-2222-2222-222222222222",
		ContainerId:   "containerd://abcdef",
		Mode:          string(capture.ModeAuto),
		Interface:     "any",
		Filter: &agentv1.Filter{
			Protocols:        []string{"tcp"},
			SourceCidrs:      []string{"192.0.2.0/24"},
			DestinationCidrs: []string{"198.51.100.0/24"},
			SourcePorts:      []*agentv1.PortRange{{First: 1024, Last: 2048}},
			DestinationPorts: []*agentv1.PortRange{{First: 443, Last: 443}},
		},
		SnapLen:              2048,
		MaxPacketsPerSecond:  1000,
		MaxBytesPerSecond:    1048576,
		ConfigurationVersion: "config-v1",
	}
}

func newBufconnClient(t *testing.T, service *Service) (agentv1.AgentClient, func()) {
	t.Helper()
	listener := bufconn.Listen(1024 * 1024)
	server := grpc.NewServer()
	agentv1.RegisterAgentServer(server, service)
	go func() {
		_ = server.Serve(listener)
	}()
	conn, err := grpc.NewClient(
		"passthrough:///bufconn",
		grpc.WithContextDialer(func(context.Context, string) (net.Conn, error) {
			return listener.Dial()
		}),
		grpc.WithTransportCredentials(insecure.NewCredentials()),
	)
	if err != nil {
		server.Stop()
		_ = listener.Close()
		t.Fatal(err)
	}
	cleanup := func() {
		_ = conn.Close()
		server.Stop()
		_ = listener.Close()
	}
	return agentv1.NewAgentClient(conn), cleanup
}
