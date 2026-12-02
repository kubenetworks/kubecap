package controller

import (
	"reflect"
	"testing"
	"time"

	kubecapv1 "github.com/kubenetworks/kubecap/api/kubecap/v1alpha1"
	"github.com/kubenetworks/kubecap/internal/capture"
	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"
)

const testNamespace = "shop"

func TestGenerationAdvancesOnConfigurationChange(t *testing.T) {
	session := kubecapv1.CaptureSession{}
	session.Status.Generation = 3
	session.Annotations = map[string]string{configHashAnnotation: "old"}
	changed := advanceGeneration(&session, "new")
	if !changed || session.Status.Generation != 4 {
		t.Fatalf("generation=%d changed=%v", session.Status.Generation, changed)
	}
	if got := session.Annotations[configHashAnnotation]; got != "new" {
		t.Fatalf("config hash=%q, want new", got)
	}
	if advanceGeneration(&session, "new") {
		t.Fatal("unchanged config advanced generation")
	}
}

func TestDeploymentOwner(t *testing.T) {
	pod := podWithOwner("ReplicaSet", "web-7d4f")
	owner, err := resolveWorkloadOwner(testClientWithDeployment("web"), pod)
	if err != nil || owner.Kind != "Deployment" || owner.Name != "web" {
		t.Fatalf("owner=%v err=%v", owner, err)
	}
}

func TestStatefulSetOwnerIsDirect(t *testing.T) {
	pod := podWithOwner("StatefulSet", "database")
	owner, err := resolveWorkloadOwner(testClientWithDeployment("unused"), pod)
	if err != nil || owner.Kind != "StatefulSet" || owner.Name != "database" {
		t.Fatalf("owner=%v err=%v", owner, err)
	}
}

func TestOwnerResolutionRejectsMissingController(t *testing.T) {
	pod := podWithOwner("ReplicaSet", "orphan")
	pod.OwnerReferences = nil
	if _, err := resolveWorkloadOwner(testClientWithDeployment("web"), pod); err == nil {
		t.Fatal("expected an unowned Pod to be rejected")
	}
}

func TestCaptureProtoRequestIssuesBoundedStartDeadline(t *testing.T) {
	issuedAt := time.Unix(1_700_000_000, 123)
	request := requestToProto(validAgentRequest(), issuedAt)
	if request.StartDeadline == nil {
		t.Fatal("Capture request has no Server-issued start deadline")
	}
	if got, want := request.StartDeadline.AsTime(), issuedAt.Add(captureStartRequestTTL); !got.Equal(want) {
		t.Fatalf("start deadline=%s, want %s", got, want)
	}
	if captureStartRequestTTL != 5*time.Minute {
		t.Fatalf("start TTL=%s, want the documented five-minute clock-skew allowance", captureStartRequestTTL)
	}
}

func TestToCaptureRequestCopiesFieldsAndSelectsRunningContainer(t *testing.T) {
	snapLen := 128
	storeRaw := false
	policy := &kubecapv1.CapturePolicy{
		ObjectMeta: metav1.ObjectMeta{Name: "web", Namespace: testNamespace},
		Spec: kubecapv1.CapturePolicySpec{
			WorkloadRef: kubecapv1.WorkloadRef{Kind: "Deployment", Name: "web"},
			CaptureMode: "libpcap", Interface: "eth0", BPFFilter: "tcp port 80",
			SnapLen: &snapLen, StoreRaw: &storeRaw,
			MaxPacketsPerSecond: 123, MaxBytesPerSecond: 4567,
			Filter: kubecapv1.FilterSpec{
				Protocols: []string{"tcp"}, SourceCIDRs: []string{"10.0.0.0/8"},
				DestinationCIDRs: []string{"192.168.0.0/16"},
				SourcePorts:      []kubecapv1.PortRange{{First: 1000, Last: 1002}},
				DestinationPorts: []kubecapv1.PortRange{{First: 80, Last: 80}},
			},
		},
	}
	session := &kubecapv1.CaptureSession{
		Spec:   kubecapv1.CaptureSessionSpec{PodUID: "pod-uid"},
		Status: kubecapv1.CaptureSessionStatus{SessionID: "session-id", Generation: 7},
	}
	pod := runningPod("web-7d4f-abcde", "pod-uid")
	pod.Status.ContainerStatuses[0].State = corev1.ContainerState{Waiting: &corev1.ContainerStateWaiting{}}
	pod.Status.ContainerStatuses = append(pod.Status.ContainerStatuses, corev1.ContainerStatus{
		Name: "app", ContainerID: "containerd://running", State: corev1.ContainerState{Running: &corev1.ContainerStateRunning{}},
	})

	got, err := ToCaptureRequest(policy, session, pod)
	if err != nil {
		t.Fatal(err)
	}
	want := capture.Request{
		SessionID: "session-id", Generation: 7, PodUID: "pod-uid", ContainerID: "containerd://running",
		Mode: capture.ModeLibpcap, Interface: "eth0", BPFFilter: "tcp port 80", SnapLen: 128,
		MaxPacketsPerSecond: 123, MaxBytesPerSecond: 4567,
		Filter: capture.Filter{
			Protocols: []string{"tcp"}, SourceCIDRs: []string{"10.0.0.0/8"},
			DestinationCIDRs: []string{"192.168.0.0/16"},
			SourcePorts:      []capture.PortRange{{First: 1000, Last: 1002}},
			DestinationPorts: []capture.PortRange{{First: 80, Last: 80}},
		},
		ConfigurationVersion: ConfigurationHash(policy.Spec),
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("request mismatch\n got: %#v\nwant: %#v", got, want)
	}
	got.Filter.Protocols[0] = "udp"
	if policy.Spec.Filter.Protocols[0] != "tcp" {
		t.Fatal("request filter aliases the policy")
	}
}

func TestToCaptureRequestAppliesDefaultsWithoutOverwritingExplicitZero(t *testing.T) {
	pod := runningPod("web-0", "pod-uid")
	session := &kubecapv1.CaptureSession{
		Spec:   kubecapv1.CaptureSessionSpec{PodUID: "pod-uid"},
		Status: kubecapv1.CaptureSessionStatus{SessionID: "session-id", Generation: 1},
	}
	policy := &kubecapv1.CapturePolicy{}
	got, err := ToCaptureRequest(policy, session, pod)
	if err != nil {
		t.Fatal(err)
	}
	if got.Mode != capture.ModeAuto || got.Interface != "any" || got.SnapLen != 2048 ||
		got.MaxPacketsPerSecond != 1000 || got.MaxBytesPerSecond != 1048576 {
		t.Fatalf("defaults not applied: %#v", got)
	}

	zero := 0
	storeRaw := false
	policy.Spec.SnapLen = &zero
	policy.Spec.StoreRaw = &storeRaw
	got, err = ToCaptureRequest(policy, session, pod)
	if err != nil {
		t.Fatal(err)
	}
	if got.SnapLen != 0 {
		t.Fatalf("explicit zero snapLen became %d", got.SnapLen)
	}
	if ConfigurationHash(policy.Spec) == ConfigurationHash(kubecapv1.CapturePolicySpec{}) {
		t.Fatal("explicit zero/false configuration must have a distinct hash from defaults")
	}
}

func TestToCaptureRequestRejectsUnsupportedOrUnavailablePods(t *testing.T) {
	session := &kubecapv1.CaptureSession{
		Spec:   kubecapv1.CaptureSessionSpec{PodUID: "pod-uid"},
		Status: kubecapv1.CaptureSessionStatus{SessionID: "session-id", Generation: 1},
	}
	policy := &kubecapv1.CapturePolicy{}
	hostPod := runningPod("host", "pod-uid")
	hostPod.Spec.HostNetwork = true
	if _, err := ToCaptureRequest(policy, session, hostPod); err == nil {
		t.Fatal("expected hostNetwork Pod rejection")
	}
	notRunning := runningPod("waiting", "pod-uid")
	notRunning.Status.ContainerStatuses[0].State = corev1.ContainerState{}
	if _, err := ToCaptureRequest(policy, session, notRunning); err == nil {
		t.Fatal("expected a Pod without a Running container to be rejected")
	}
}

func TestToCaptureRequestRejectsInvalidCaptureConfiguration(t *testing.T) {
	session := &kubecapv1.CaptureSession{
		Spec:   kubecapv1.CaptureSessionSpec{PodUID: "pod-uid"},
		Status: kubecapv1.CaptureSessionStatus{SessionID: "session-id", Generation: 1},
	}
	tests := []struct {
		name   string
		mutate func(*kubecapv1.CapturePolicySpec)
	}{
		{name: "invalid CIDR", mutate: func(spec *kubecapv1.CapturePolicySpec) {
			spec.Filter.SourceCIDRs = []string{"not-a-cidr"}
		}},
		{name: "unsupported protocol", mutate: func(spec *kubecapv1.CapturePolicySpec) {
			spec.Filter.Protocols = []string{"sctp"}
		}},
		{name: "filter list overflow", mutate: func(spec *kubecapv1.CapturePolicySpec) {
			spec.Filter.Protocols = make([]string, 17)
			for i := range spec.Filter.Protocols {
				spec.Filter.Protocols[i] = "tcp"
			}
		}},
		{name: "invalid port range", mutate: func(spec *kubecapv1.CapturePolicySpec) {
			spec.Filter.DestinationPorts = []kubecapv1.PortRange{{First: 81, Last: 80}}
		}},
		{name: "invalid capture mode", mutate: func(spec *kubecapv1.CapturePolicySpec) {
			spec.CaptureMode = "invalid"
		}},
		{name: "eBPF with BPF filter", mutate: func(spec *kubecapv1.CapturePolicySpec) {
			spec.CaptureMode = "ebpf"
			spec.BPFFilter = "tcp port 80"
		}},
		{name: "snapLen overflows uint32", mutate: func(spec *kubecapv1.CapturePolicySpec) {
			snapLen := int(uint64(1) << 32)
			spec.SnapLen = &snapLen
		}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			policy := &kubecapv1.CapturePolicy{}
			tc.mutate(&policy.Spec)
			if _, err := ToCaptureRequest(policy, session, runningPod("web-0", "pod-uid")); err == nil {
				t.Fatal("expected invalid policy configuration to be rejected")
			}
		})
	}
}

func TestConfigurationHashIsStableAfterDefaulting(t *testing.T) {
	defaultSnapLen, defaultStoreRaw := 2048, true
	explicit := kubecapv1.CapturePolicySpec{SnapLen: &defaultSnapLen, StoreRaw: &defaultStoreRaw}
	if got, want := ConfigurationHash(kubecapv1.CapturePolicySpec{}), ConfigurationHash(explicit); got != want {
		t.Fatalf("defaulted hashes differ: %q != %q", got, want)
	}
}

func podWithOwner(kind, name string) *corev1.Pod {
	controller := true
	return &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{
			Name: "web-7d4f-abcde", Namespace: testNamespace, UID: types.UID("pod-uid"),
			OwnerReferences: []metav1.OwnerReference{{APIVersion: "apps/v1", Kind: kind, Name: name, Controller: &controller}},
		},
	}
}

func testClientWithDeployment(name string) client.Client {
	scheme := runtime.NewScheme()
	if err := corev1.AddToScheme(scheme); err != nil {
		panic(err)
	}
	if err := appsv1.AddToScheme(scheme); err != nil {
		panic(err)
	}
	controller := true
	deployment := &appsv1.Deployment{ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: testNamespace, UID: types.UID("deployment-uid")}}
	replicaSet := &appsv1.ReplicaSet{ObjectMeta: metav1.ObjectMeta{
		Name: "web-7d4f", Namespace: testNamespace, UID: types.UID("replicaset-uid"),
		OwnerReferences: []metav1.OwnerReference{{APIVersion: "apps/v1", Kind: "Deployment", Name: name, UID: deployment.UID, Controller: &controller}},
	}}
	return fake.NewClientBuilder().WithScheme(scheme).WithObjects(deployment, replicaSet).Build()
}

func runningPod(name, uid string) *corev1.Pod {
	return &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: testNamespace, UID: types.UID(uid)},
		Spec:       corev1.PodSpec{NodeName: "node-a"},
		Status: corev1.PodStatus{
			Phase: corev1.PodRunning, PodIP: "10.1.0.10",
			ContainerStatuses: []corev1.ContainerStatus{{
				Name: "app", ContainerID: "containerd://container", State: corev1.ContainerState{Running: &corev1.ContainerStateRunning{}},
			}},
		},
	}
}
