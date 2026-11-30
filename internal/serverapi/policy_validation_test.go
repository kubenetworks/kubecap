package serverapi

import (
	"context"
	"encoding/json"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"

	kubecapv1 "github.com/kubenetworks/kubecap/api/kubecap/v1alpha1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	ctrlclient "sigs.k8s.io/controller-runtime/pkg/client"
)

type policyWriteRecorder struct {
	creates atomic.Int64
	updates atomic.Int64
}

func (r *policyWriteRecorder) reset() {
	r.creates.Store(0)
	r.updates.Store(0)
}

func (r *policyWriteRecorder) total() int64 {
	return r.creates.Load() + r.updates.Load()
}

type policyWriteRecordingClient struct {
	ctrlclient.Client
	recorder *policyWriteRecorder
}

func (c *policyWriteRecordingClient) Create(ctx context.Context, obj ctrlclient.Object, opts ...ctrlclient.CreateOption) error {
	c.recorder.creates.Add(1)
	return c.Client.Create(ctx, obj, opts...)
}

func (c *policyWriteRecordingClient) Update(ctx context.Context, obj ctrlclient.Object, opts ...ctrlclient.UpdateOption) error {
	c.recorder.updates.Add(1)
	return c.Client.Update(ctx, obj, opts...)
}

func TestPolicyValidationRejectsInvalidSpecsBeforePersistence(t *testing.T) {
	for _, method := range []string{http.MethodPost, http.MethodPut} {
		t.Run(method, func(t *testing.T) {
			for _, tc := range invalidPolicySpecCases() {
				t.Run(tc.name, func(t *testing.T) {
					at := newAPITest(t)
					target := "/api/v1/policies?namespace=shop"
					if method == http.MethodPut {
						target = "/api/v1/policies/web?namespace=shop"
						original := &kubecapv1.CapturePolicy{
							ObjectMeta: metav1.ObjectMeta{Name: "web", Namespace: "shop"},
							Spec:       validPolicySpecForValidation(),
						}
						if err := at.kube.Create(context.Background(), original); err != nil {
							t.Fatal(err)
						}
						at.policyWrites.reset()
					}

					spec := validPolicySpecForValidation()
					tc.mutate(&spec)
					body, err := json.Marshal(policyDTO{
						Metadata: metav1.ObjectMeta{Name: "web", Namespace: "shop"},
						Spec:     spec,
					})
					if err != nil {
						t.Fatal(err)
					}
					req := at.request(t, method, target, strings.NewReader(string(body)))
					rr := at.serve(req)
					if rr.Code != http.StatusBadRequest {
						t.Fatalf("status=%d body=%s, want 400", rr.Code, rr.Body.String())
					}
					if writes := at.policyWrites.total(); writes != 0 {
						t.Fatalf("invalid policy caused %d CRD writes", writes)
					}
				})
			}
		})
	}
}

func validPolicySpecForValidation() kubecapv1.CapturePolicySpec {
	return kubecapv1.CapturePolicySpec{
		WorkloadRef: kubecapv1.WorkloadRef{Kind: "Deployment", Name: "web"},
		CaptureMode: "auto",
		Interface:   "any",
	}
}

func invalidPolicySpecCases() []struct {
	name   string
	mutate func(*kubecapv1.CapturePolicySpec)
} {
	return []struct {
		name   string
		mutate func(*kubecapv1.CapturePolicySpec)
	}{
		{name: "source CIDR", mutate: func(spec *kubecapv1.CapturePolicySpec) {
			spec.Filter.SourceCIDRs = []string{"not-a-cidr"}
		}},
		{name: "destination CIDR", mutate: func(spec *kubecapv1.CapturePolicySpec) {
			spec.Filter.DestinationCIDRs = []string{"10.0.0.0/99"}
		}},
		{name: "protocol", mutate: func(spec *kubecapv1.CapturePolicySpec) {
			spec.Filter.Protocols = []string{"sctp"}
		}},
		{name: "protocol count", mutate: func(spec *kubecapv1.CapturePolicySpec) {
			spec.Filter.Protocols = repeatedProtocols(17)
		}},
		{name: "source CIDR count", mutate: func(spec *kubecapv1.CapturePolicySpec) {
			spec.Filter.SourceCIDRs = repeatedCIDRs(17)
		}},
		{name: "destination CIDR count", mutate: func(spec *kubecapv1.CapturePolicySpec) {
			spec.Filter.DestinationCIDRs = repeatedCIDRs(17)
		}},
		{name: "source port count", mutate: func(spec *kubecapv1.CapturePolicySpec) {
			spec.Filter.SourcePorts = repeatedPortRanges(17)
		}},
		{name: "destination port count", mutate: func(spec *kubecapv1.CapturePolicySpec) {
			spec.Filter.DestinationPorts = repeatedPortRanges(17)
		}},
		{name: "source port range", mutate: func(spec *kubecapv1.CapturePolicySpec) {
			spec.Filter.SourcePorts = []kubecapv1.PortRange{{First: 0, Last: 80}}
		}},
		{name: "destination port range", mutate: func(spec *kubecapv1.CapturePolicySpec) {
			spec.Filter.DestinationPorts = []kubecapv1.PortRange{{First: 81, Last: 80}}
		}},
		{name: "capture mode", mutate: func(spec *kubecapv1.CapturePolicySpec) {
			spec.CaptureMode = "invalid"
		}},
		{name: "eBPF with BPF filter", mutate: func(spec *kubecapv1.CapturePolicySpec) {
			spec.CaptureMode = "ebpf"
			spec.BPFFilter = "tcp port 80"
		}},
		{name: "eBPF with non-default interface", mutate: func(spec *kubecapv1.CapturePolicySpec) {
			spec.CaptureMode = "ebpf"
			spec.Interface = "eth0"
		}},
		{name: "eBPF with libpcap snapLen", mutate: func(spec *kubecapv1.CapturePolicySpec) {
			spec.CaptureMode = "ebpf"
			snapLen := 4096
			spec.SnapLen = &snapLen
		}},
		{name: "snapLen overflows uint32", mutate: func(spec *kubecapv1.CapturePolicySpec) {
			snapLen := int(uint64(1) << 32)
			spec.SnapLen = &snapLen
		}},
	}
}

func repeatedProtocols(count int) []string {
	values := make([]string, count)
	for i := range values {
		values[i] = "tcp"
	}
	return values
}

func repeatedCIDRs(count int) []string {
	values := make([]string, count)
	for i := range values {
		values[i] = "10.0.0.0/8"
	}
	return values
}

func repeatedPortRanges(count int) []kubecapv1.PortRange {
	values := make([]kubecapv1.PortRange, count)
	for i := range values {
		values[i] = kubecapv1.PortRange{First: 80, Last: 80}
	}
	return values
}
