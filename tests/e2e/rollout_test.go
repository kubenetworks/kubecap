//go:build e2e

package e2e

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"testing"
	"time"

	kubecapv1 "github.com/kubenetworks/kubecap/api/kubecap/v1alpha1"
	"github.com/kubenetworks/kubecap/internal/controller"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

func TestRolloutCreatesNewSession(t *testing.T) {
	env := requireCluster(t)
	env.ApplyPolicy(t, rolloutPolicy("rollout-ebpf", "Deployment", "web", "ebpf", true))
	oldUID := env.WaitForPolicySession(t, "shop", "web", "rollout-ebpf", "ebpf")
	env.GenerateHTTP(t, "shop", oldUID)
	env.AssertPackets(t, "shop", oldUID, "HTTP")
	env.RolloutRestart(t, "shop", "web")
	newUID := env.WaitForNewSession(t, "shop", "web", "rollout-ebpf", oldUID)
	if newUID == oldUID {
		t.Fatal("Pod UID did not change")
	}
	env.GenerateHTTP(t, "shop", newUID)
	env.AssertPackets(t, "shop", newUID, "HTTP")
	env.AssertSessionMode(t, newUID, "ebpf")
}

func TestEBPFCapturesHTTPDNSTCPAndUDP(t *testing.T) {
	env := requireCluster(t)
	env.ApplyPolicy(t, rolloutPolicy("protocols-ebpf", "Deployment", "traffic", "ebpf", true))
	uid := env.WaitForPolicySession(t, "shop", "traffic", "protocols-ebpf", "ebpf")
	env.AssertSessionMode(t, uid, "ebpf")
	for _, protocol := range []string{"HTTP", "DNS", "TCP", "UDP"} {
		t.Run(protocol, func(t *testing.T) { env.AssertPackets(t, "shop", uid, protocol) })
	}
}

func TestForcedLibpcapCapture(t *testing.T) {
	env := requireCluster(t)
	env.ApplyPolicy(t, rolloutPolicy("forced-libpcap", "StatefulSet", "db", "libpcap", true))
	uid := env.WaitForPolicySession(t, "shop", "db", "forced-libpcap", "libpcap")
	env.AssertPackets(t, "shop", uid, "TCP")
}

func TestAutoFallsBackToLibpcap(t *testing.T) {
	env := requireCluster(t)
	pod := env.ReadyWorkloadPod(t, "shop", "db")
	env.FreshAgentWithInvalidBPF(t, pod.Spec.NodeName)
	policy := rolloutPolicy("auto-fallback", "StatefulSet", "db", "auto", true)
	env.ApplyPolicy(t, policy)
	uid := env.WaitForPolicySession(t, "shop", "db", "auto-fallback", "libpcap")
	session := env.RunningSession(t, "shop", uid)
	if session.Status.FallbackReason == "" {
		t.Fatal("auto fallback did not report fallbackReason")
	}
	env.AssertPackets(t, "shop", uid, "TCP")
}

func TestExplicitEBPFRejectsBPFFilter(t *testing.T) {
	env := requireCluster(t)
	client := env.Login(t, "capture", env.baseURL)
	policy := rolloutPolicy("invalid-ebpf-filter", "Deployment", "web", "ebpf", true)
	policy.Spec.BPFFilter = "tcp"
	body, err := json.Marshal(policyDTO{Metadata: policy.ObjectMeta, Spec: policy.Spec})
	if err != nil {
		t.Fatal(err)
	}
	response := client.Do(t, http.MethodPost, "/api/v1/policies", map[string]string{"namespace": "shop"}, body)
	if response.Status != http.StatusBadRequest {
		env.Kubectl(t, nil, "-n", "shop", "delete", "capturepolicy", policy.Name, "--ignore-not-found", "--wait=false")
		t.Fatalf("explicit eBPF with bpfFilter returned %d, want 400: %s", response.Status, response.Body)
	}
	if !strings.Contains(strings.ToLower(string(response.Body)), "libpcap") {
		t.Fatalf("validation error does not explain required capture mode: %s", response.Body)
	}
}

func TestHostNetworkIsUnsupported(t *testing.T) {
	env := requireCluster(t)
	env.ApplyPolicy(t, rolloutPolicy("hostnet-unsupported", "Deployment", "hostnet", "auto", true))
	pod := env.ReadyWorkloadPod(t, "shop", "hostnet")
	env.WaitForCondition(t, "shop", string(pod.UID), "HostNetworkUnsupported", "Failed")
}

func TestRawDisabledMetadataSurvivesButExportIsRejected(t *testing.T) {
	env := requireCluster(t)
	env.ApplyPolicy(t, rolloutPolicy("raw-disabled", "StatefulSet", "db", "libpcap", false))
	uid := env.WaitForPolicySession(t, "shop", "db", "raw-disabled", "libpcap")
	env.AssertPackets(t, "shop", uid, "TCP")
	session := env.RunningSession(t, "shop", uid)
	client := env.Login(t, "viewpayload", env.baseURL)
	packets := client.PacketQueryGeneration(t, session.Status.SessionID, "TCP", session.Status.Generation)
	if len(packets) == 0 || packets[0].ID == "" {
		t.Fatal("raw-disabled capture returned no packet metadata")
	}
	response := client.Do(t, http.MethodGet, "/api/v1/packets/"+packets[0].ID, map[string]string{"namespace": "shop"}, nil)
	if response.Status != http.StatusOK {
		t.Fatalf("packet detail returned %d: %s", response.Status, response.Body)
	}
	var detail packetDTO
	if err := json.Unmarshal(response.Body, &detail); err != nil {
		t.Fatal(err)
	}
	if detail.RawBase64 != "" {
		t.Fatal("storeRaw=false exposed raw packet bytes")
	}
	response = env.Export(t, client, session.Status.SessionID, session.Status.Generation, time.Now().Add(-10*time.Minute), time.Now().Add(time.Minute))
	if response.Status != http.StatusConflict {
		t.Fatalf("raw-disabled export returned %d, want 409: %s", response.Status, response.Body)
	}
}

func TestMixedLinkTypeExportReturnsConflict(t *testing.T) {
	env := requireCluster(t)
	start := time.Now().Add(-time.Minute)
	policy := rolloutPolicy("mixed-links", "StatefulSet", "db", "ebpf", true)
	env.ApplyPolicy(t, policy)
	uid := env.WaitForPolicySession(t, "shop", "db", "mixed-links", "ebpf")
	env.AssertPackets(t, "shop", uid, "TCP")
	before := env.RunningSession(t, "shop", uid)
	policy.Spec.CaptureMode = "libpcap"
	env.ApplyPolicy(t, policy)
	env.WaitForGeneration(t, uid, "libpcap", before.Status.Generation+1)
	env.AssertPackets(t, "shop", uid, "TCP")
	session := env.RunningSession(t, "shop", uid)
	client := env.Login(t, "viewpayload", env.baseURL)
	response := env.Export(t, client, session.Status.SessionID, 0, start, time.Now().Add(time.Minute))
	if response.Status != http.StatusConflict || !strings.Contains(string(response.Body), "mixed link types") {
		t.Fatalf("mixed-generation export returned %d, want mixed-link 409: %s", response.Status, response.Body)
	}
	response = env.Export(t, client, session.Status.SessionID, session.Status.Generation, start, time.Now().Add(time.Minute))
	if response.Status != http.StatusOK {
		t.Fatalf("single-generation export returned %d: %s", response.Status, response.Body)
	}
	assertPCAP(t, response.Body)
}

func TestRBACUsersPayloadDenialAndCLIApply(t *testing.T) {
	env := requireCluster(t)
	directory := t.TempDir()
	policy := rolloutPolicy("rbac-cli", "Deployment", "web", "ebpf", true)
	data, err := json.Marshal(struct {
		metav1.TypeMeta `json:",inline"`
		Metadata        metav1.ObjectMeta           `json:"metadata"`
		Spec            kubecapv1.CapturePolicySpec `json:"spec"`
	}{TypeMeta: policy.TypeMeta, Metadata: policy.ObjectMeta, Spec: policy.Spec})
	if err != nil {
		t.Fatal(err)
	}
	policyFile := filepath.Join(directory, "policy.json")
	if err := os.WriteFile(policyFile, data, 0o600); err != nil {
		t.Fatal(err)
	}
	captureToken := env.TokenFile(t, "capture", directory)
	output := env.CLI(t, env.cli, nil, "--certificate-authority", env.ingressCA, "--namespace", "shop", "policy", "--server", env.baseURL, "--token-file", captureToken, "apply", "-f", policyFile)
	if !strings.Contains(output, "CapturePolicy shop/rbac-cli applied") {
		t.Fatalf("unexpected policy apply output: %s", output)
	}
	env.Kubectl(t, nil, "-n", "shop", "get", "capturepolicy", "rbac-cli")
	env.policyHashes[policy.Name] = controller.ConfigurationHash(policy.Spec)
	t.Cleanup(func() {
		_, _ = env.kubectl(context.Background(), nil, "-n", "shop", "delete", "capturepolicy", "rbac-cli", "--ignore-not-found", "--wait=false")
	})
	uid := env.WaitForPolicySession(t, "shop", "web", "rbac-cli", "ebpf")
	session := env.RunningSession(t, "shop", uid)
	env.AssertPackets(t, "shop", uid, "TCP")

	capture := env.Login(t, "capture", env.baseURL)
	response := capture.Do(t, http.MethodGet, "/api/v1/packets", map[string]string{"namespace": "shop", "session": session.Status.SessionID}, nil)
	if response.Status != http.StatusForbidden {
		t.Fatalf("capture-only user read traffic: status=%d body=%s", response.Status, response.Body)
	}

	traffic := env.Login(t, "viewtraffic", env.baseURL)
	response = traffic.Do(t, http.MethodGet, "/api/v1/packets", map[string]string{"namespace": "shop", "session": session.Status.SessionID, "limit": "10"}, nil)
	if response.Status != http.StatusOK {
		t.Fatalf("viewtraffic user could not read traffic: %d %s", response.Status, response.Body)
	}
	response = env.Export(t, traffic, session.Status.SessionID, 0, time.Now().Add(-10*time.Minute), time.Now().Add(time.Minute))
	if response.Status != http.StatusForbidden {
		t.Fatalf("viewtraffic user exported payloads: status=%d body=%s", response.Status, response.Body)
	}
	newPolicy := rolloutPolicy("viewtraffic-must-not-capture", "Deployment", "web", "ebpf", true)
	body, _ := json.Marshal(policyDTO{Metadata: newPolicy.ObjectMeta, Spec: newPolicy.Spec})
	response = traffic.Do(t, http.MethodPost, "/api/v1/policies", map[string]string{"namespace": "shop"}, body)
	if response.Status != http.StatusForbidden {
		t.Fatalf("viewtraffic user created policy: status=%d body=%s", response.Status, response.Body)
	}

	payload := env.Login(t, "viewpayload", env.baseURL)
	response = env.Export(t, payload, session.Status.SessionID, 0, time.Now().Add(-10*time.Minute), time.Now().Add(time.Minute))
	if response.Status != http.StatusOK {
		t.Fatalf("viewpayload user could not export PCAP: %d %s", response.Status, response.Body)
	}
	assertPCAP(t, response.Body)
	payloadToken := env.TokenFile(t, "viewpayload", directory)
	output = env.CLI(t, env.cli, nil, "--certificate-authority", env.ingressCA, "--namespace", "shop", "policy", "--server", env.baseURL, "--token-file", payloadToken, "list")
	if !strings.Contains(output, "rbac-cli") {
		t.Fatalf("policy list omitted applied policy: %s", output)
	}
}

func TestHTTPSIngressAndLocalhostForwarding(t *testing.T) {
	env := requireCluster(t)
	response := env.Login(t, "viewpayload", env.baseURL).Do(t, http.MethodGet, "/api/v1/sessions", map[string]string{"namespace": "shop"}, nil)
	if response.Status != http.StatusOK {
		t.Fatalf("HTTPS Ingress session request returned %d: %s", response.Status, response.Body)
	}
	client := env.Login(t, "viewpayload", env.baseURL)
	if !client.secureLogin {
		t.Fatal("HTTPS login did not set Secure session and CSRF cookies")
	}
	for _, binary := range []string{env.cli, env.kubectlCLI} {
		t.Run(filepath.Base(binary), func(t *testing.T) {
			env.AssertWebForward(t, binary)
		})
	}
	// Token login and authenticated session listing are exercised by AssertWebForward.
}

func TestAgentRestartCleansTCAndRestoresCapture(t *testing.T) {
	env := requireCluster(t)
	env.ApplyPolicy(t, rolloutPolicy("agent-restart", "StatefulSet", "db", "ebpf", true))
	uid := env.WaitForPolicySession(t, "shop", "db", "agent-restart", "ebpf")
	env.AssertPackets(t, "shop", uid, "TCP")
	before := env.RunningSession(t, "shop", uid)
	pod := env.ReadyWorkloadPod(t, "shop", "db")
	agent := env.AgentOnNode(t, pod.Spec.NodeName)
	beforeTC := env.TCFilters(t, agent.Name)
	_ = os.WriteFile(filepath.Join(env.artifacts, "tc-before-agent-restart.txt"), []byte(beforeTC), 0o600)
	env.Kubectl(t, nil, "-n", "kubecap", "delete", "pod", agent.Name, "--wait=false")
	env.WaitForNewAgent(t, agent.Name, pod.Spec.NodeName)
	env.WaitForGeneration(t, uid, "ebpf", before.Status.Generation+1)
	env.AssertPackets(t, "shop", uid, "TCP")
	newAgent := env.AgentOnNode(t, pod.Spec.NodeName)
	afterTC := env.TCFilters(t, newAgent.Name)
	_ = os.WriteFile(filepath.Join(env.artifacts, "tc-after-agent-restart.txt"), []byte(afterTC), 0o600)
	beforeCount := strings.Count(beforeTC, "direct-action")
	afterCount := strings.Count(afterTC, "direct-action")
	if beforeCount == 0 || afterCount != beforeCount {
		t.Fatalf("TC filter count changed across Agent restart: before=%d after=%d\nbefore:\n%s\nafter:\n%s", beforeCount, afterCount, beforeTC, afterTC)
	}
}

func TestClickHouseOutageReportsDropsAndRecovers(t *testing.T) {
	env := requireCluster(t)
	env.ApplyPolicy(t, rolloutPolicy("clickhouse-outage", "StatefulSet", "db", "ebpf", true))
	uid := env.WaitForPolicySession(t, "shop", "db", "clickhouse-outage", "ebpf")
	env.AssertPackets(t, "shop", uid, "TCP")
	env.Kubectl(t, nil, "-n", "shop", "set", "env", "deployment/traffic", "UDP_ONLY=1", "UDP_ONE_WAY=1", "UDP_TARGET=db-0.db.shop.svc:9091", "RATE=2000")
	env.Kubectl(t, nil, "-n", "shop", "rollout", "status", "deployment/traffic", "--timeout=180s")
	t.Cleanup(func() {
		_, _ = env.kubectl(context.Background(), nil, "-n", "shop", "set", "env", "deployment/traffic", "UDP_ONLY=0", "UDP_ONE_WAY=0", "UDP_TARGET=web.shop.svc:9091", "RATE=20")
		_, _ = env.kubectl(context.Background(), nil, "-n", "kubecap", "scale", "statefulset/kubecap-clickhouse", "--replicas=1")
	})
	preOutage := env.RunningSession(t, "shop", uid)
	env.Kubectl(t, nil, "-n", "kubecap", "scale", "statefulset/kubecap-clickhouse", "--replicas=0")
	env.Kubectl(t, nil, "-n", "kubecap", "wait", "--for=delete", "pod/kubecap-clickhouse-0", "--timeout=120s")
	var session kubecapv1.CaptureSession
	deadline := time.Now().Add(2 * time.Minute)
	for time.Now().Before(deadline) {
		session = env.Session(t, "shop", uid)
		if session.Status.Dropped > preOutage.Status.Dropped {
			break
		}
		time.Sleep(2 * time.Second)
	}
	if session.Status.Dropped <= preOutage.Status.Dropped {
		t.Fatalf("ClickHouse outage produced no new drop delta: preOutage=%d received=%d written=%d dropped=%d", preOutage.Status.Dropped, session.Status.Received, session.Status.Written, session.Status.Dropped)
	}
	duringOutage := session
	env.Kubectl(t, nil, "-n", "kubecap", "scale", "statefulset/kubecap-clickhouse", "--replicas=1")
	env.Kubectl(t, nil, "-n", "kubecap", "rollout", "status", "statefulset/kubecap-clickhouse", "--timeout=300s")
	env.Kubectl(t, nil, "-n", "kubecap", "rollout", "status", "deployment/kubecap-server", "--timeout=300s")
	client := env.Login(t, "viewpayload", env.baseURL)
	deadline = time.Now().Add(2 * time.Minute)
	var recovered kubecapv1.CaptureSession
	var visible []packetDTO
	for time.Now().Before(deadline) {
		session = env.Session(t, "shop", uid)
		if session.Status.Phase == "Running" && session.Status.Written > duringOutage.Status.Written {
			recovered = session
			visible = client.PacketQueryAllowUnavailable(t, session.Status.SessionID, "UDP", session.Status.Generation)
			if len(visible) > 0 {
				break
			}
		}
		time.Sleep(2 * time.Second)
	}
	snapshots := []counterSnapshot{
		{SessionID: preOutage.Status.SessionID, Received: preOutage.Status.Received, Written: preOutage.Status.Written, Dropped: preOutage.Status.Dropped},
		{SessionID: duringOutage.Status.SessionID, Received: duringOutage.Status.Received, Written: duringOutage.Status.Written, Dropped: duringOutage.Status.Dropped},
		{SessionID: recovered.Status.SessionID, Received: recovered.Status.Received, Written: recovered.Status.Written, Dropped: recovered.Status.Dropped},
	}
	if err := validateOutageRecovery(snapshots[0:1], snapshots[1:2], snapshots[2:3], visibleSessionCount(visible)); err != nil {
		t.Fatalf("ClickHouse recovery evidence failed: %v", err)
	}
	env.WaitForAPIDrops(t, client, recovered.Status.SessionID, recovered.Status.Dropped)
	t.Logf("ClickHouse outage drop delta=%d; post-recovery Written delta=%d; query-visible packets=%d generation=%d", recovered.Status.Dropped-preOutage.Status.Dropped, recovered.Status.Written-duringOutage.Status.Written, len(visible), recovered.Status.Generation)
}

func visibleSessionCount(packets []packetDTO) int {
	if len(packets) > 0 {
		return 1
	}
	return 0
}

func TestPCAPExportOpensWithTcpdump(t *testing.T) {
	env := requireCluster(t)
	env.ApplyPolicy(t, rolloutPolicy("pcap-compatible", "StatefulSet", "db", "libpcap", true))
	uid := env.WaitForPolicySession(t, "shop", "db", "pcap-compatible", "libpcap")
	env.AssertPackets(t, "shop", uid, "TCP")
	session := env.RunningSession(t, "shop", uid)
	client := env.Login(t, "viewpayload", env.baseURL)
	response := env.Export(t, client, session.Status.SessionID, session.Status.Generation, time.Now().Add(-10*time.Minute), time.Now().Add(time.Minute))
	if response.Status != http.StatusOK {
		t.Fatalf("PCAP export returned %d: %s", response.Status, response.Body)
	}
	assertPCAP(t, response.Body)
	path := filepath.Join(env.artifacts, "kubecap-compatible.pcap")
	if err := os.WriteFile(path, response.Body, 0o600); err != nil {
		t.Fatal(err)
	}
	tcpdump, err := exec.LookPath("tcpdump")
	if err != nil {
		t.Fatal("tcpdump is required for PCAP compatibility verification")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	output, err := exec.CommandContext(ctx, tcpdump, "-nn", "-r", path, "-c", "5").CombinedOutput()
	if err != nil || !strings.Contains(string(output), "IP") {
		t.Fatalf("tcpdump could not read exported PCAP: err=%v output=%s", err, output)
	}
	t.Logf("tcpdump read %s: %s", path, output)
}

type clusterEnv struct {
	kubeconfig   string
	root         string
	artifacts    string
	baseURL      string
	ingressCA    string
	cli          string
	kubectlCLI   string
	transport    *http.Transport
	clients      map[string]*apiClient
	rolloutUIDs  map[string]map[string]bool
	policyHashes map[string]string
}

func requireCluster(t *testing.T) *clusterEnv {
	t.Helper()
	kubeconfig := os.Getenv("KUBECAP_E2E_KUBECONFIG")
	if kubeconfig == "" {
		t.Fatal("e2e setup is missing: set KUBECAP_E2E_KUBECONFIG to the Kind kubeconfig (run bash tests/e2e/run.sh)")
	}
	info, err := os.Stat(kubeconfig)
	if err != nil || info.IsDir() {
		t.Fatalf("e2e setup is missing: KUBECAP_E2E_KUBECONFIG %q is not a readable file: %v", kubeconfig, err)
	}
	_, filename, _, _ := runtime.Caller(0)
	artifacts := os.Getenv("KUBECAP_E2E_ARTIFACTS")
	if artifacts == "" {
		artifacts = t.TempDir()
	}
	if err := os.MkdirAll(artifacts, 0o700); err != nil {
		t.Fatal(err)
	}
	baseURL := os.Getenv("KUBECAP_E2E_BASE_URL")
	if baseURL == "" {
		baseURL = "https://localhost:18443"
	}
	transport := http.DefaultTransport.(*http.Transport).Clone()
	transport.Proxy = nil
	tlsConfig := &tls.Config{MinVersion: tls.VersionTLS12}
	caPath := os.Getenv("KUBECAP_E2E_INGRESS_CA")
	if caPath == "" {
		caPath = filepath.Join(artifacts, "ingress-cert.pem")
	}
	if ca, err := os.ReadFile(caPath); err == nil {
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(ca) {
			t.Fatalf("e2e Ingress CA %q contains no certificates", caPath)
		}
		tlsConfig.RootCAs = pool
	} else {
		t.Fatalf("e2e setup is missing: Ingress CA %q: %v", caPath, err)
	}
	transport.TLSClientConfig = tlsConfig
	dialer := &net.Dialer{Timeout: 10 * time.Second}
	transport.DialContext = func(ctx context.Context, network, address string) (net.Conn, error) {
		host, port, err := net.SplitHostPort(address)
		if err == nil && host == "kubecap.localhost" {
			address = net.JoinHostPort("127.0.0.1", port)
		}
		return dialer.DialContext(ctx, network, address)
	}
	env := &clusterEnv{
		kubeconfig: kubeconfig, root: filepath.Clean(filepath.Join(filepath.Dir(filename), "../..")), artifacts: artifacts,
		baseURL: strings.TrimRight(baseURL, "/"), ingressCA: caPath, cli: os.Getenv("KUBECAP_E2E_CLI"), kubectlCLI: os.Getenv("KUBECAP_E2E_KUBECTL_CLI"),
		transport: transport, clients: map[string]*apiClient{}, rolloutUIDs: map[string]map[string]bool{},
		policyHashes: map[string]string{},
	}
	if env.cli == "" || env.kubectlCLI == "" {
		t.Fatal("e2e setup is missing: set KUBECAP_E2E_CLI and KUBECAP_E2E_KUBECTL_CLI to locally built production binaries")
	}
	return env
}

type policyDTO struct {
	Metadata metav1.ObjectMeta           `json:"metadata"`
	Spec     kubecapv1.CapturePolicySpec `json:"spec"`
}

func rolloutPolicy(name, kind, workload, mode string, storeRaw bool) *kubecapv1.CapturePolicy {
	snapLen := 2048
	return &kubecapv1.CapturePolicy{
		TypeMeta:   metav1.TypeMeta{APIVersion: kubecapv1.SchemeGroupVersion.String(), Kind: "CapturePolicy"},
		ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: "shop"},
		Spec: kubecapv1.CapturePolicySpec{
			WorkloadRef: kubecapv1.WorkloadRef{Kind: kind, Name: workload}, CaptureMode: mode, Interface: "any",
			SnapLen: &snapLen, StoreRaw: &storeRaw, MaxPacketsPerSecond: 100000, MaxBytesPerSecond: 104857600,
		},
	}
}

func (e *clusterEnv) kubectl(ctx context.Context, input []byte, args ...string) ([]byte, error) {
	allArgs := append([]string{"--kubeconfig", e.kubeconfig}, args...)
	command := exec.CommandContext(ctx, "kubectl", allArgs...)
	command.Stdin = bytes.NewReader(input)
	var stdout, stderr bytes.Buffer
	command.Stdout = &stdout
	command.Stderr = &stderr
	if err := command.Run(); err != nil {
		return nil, fmt.Errorf("kubectl %s: %w\n%s%s", strings.Join(args, " "), err, stdout.String(), stderr.String())
	}
	return stdout.Bytes(), nil
}

func (e *clusterEnv) Kubectl(t *testing.T, input []byte, args ...string) []byte {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()
	output, err := e.kubectl(ctx, input, args...)
	if err != nil {
		t.Fatal(err)
	}
	return output
}

func (e *clusterEnv) ApplyPolicy(t *testing.T, policy *kubecapv1.CapturePolicy) {
	t.Helper()
	data, err := json.Marshal(policy)
	if err != nil {
		t.Fatal(err)
	}
	e.Kubectl(t, data, "apply", "-f", "-")
	e.policyHashes[policy.Name] = controller.ConfigurationHash(policy.Spec)
	t.Cleanup(func() {
		_, _ = e.kubectl(context.Background(), nil, "-n", policy.Namespace, "delete", "capturepolicy", policy.Name, "--ignore-not-found", "--wait=false")
	})
}

func (e *clusterEnv) Pods(t *testing.T, namespace, selector string) []corev1.Pod {
	t.Helper()
	output := e.Kubectl(t, nil, "-n", namespace, "get", "pods", "-l", selector, "-o", "json")
	var list corev1.PodList
	if err := json.Unmarshal(output, &list); err != nil {
		t.Fatal(err)
	}
	return list.Items
}

func podReady(pod corev1.Pod) bool {
	if pod.Status.Phase != corev1.PodRunning || pod.DeletionTimestamp != nil {
		return false
	}
	for _, condition := range pod.Status.Conditions {
		if condition.Type == corev1.PodReady && condition.Status == corev1.ConditionTrue {
			return true
		}
	}
	return false
}

func (e *clusterEnv) ReadyWorkloadPod(t *testing.T, namespace, workload string) corev1.Pod {
	t.Helper()
	for _, pod := range e.Pods(t, namespace, "app="+workload) {
		if podReady(pod) {
			return pod
		}
	}
	t.Fatalf("no Ready Pod for %s/%s", namespace, workload)
	return corev1.Pod{}
}

func (e *clusterEnv) Sessions(t *testing.T, namespace string) []kubecapv1.CaptureSession {
	t.Helper()
	output := e.Kubectl(t, nil, "-n", namespace, "get", "capturesessions", "-o", "json")
	var list kubecapv1.CaptureSessionList
	if err := json.Unmarshal(output, &list); err != nil {
		t.Fatal(err)
	}
	return list.Items
}

func sessionForUID(sessions []kubecapv1.CaptureSession, uid string, runningOnly bool) *kubecapv1.CaptureSession {
	var selected *kubecapv1.CaptureSession
	for index := range sessions {
		session := &sessions[index]
		if session.Spec.PodUID != uid || runningOnly && session.Status.Phase != "Running" {
			continue
		}
		if selected == nil || session.CreationTimestamp.After(selected.CreationTimestamp.Time) || session.Status.Generation > selected.Status.Generation {
			selected = session
		}
	}
	return selected
}

func (e *clusterEnv) Session(t *testing.T, namespace, uid string) kubecapv1.CaptureSession {
	t.Helper()
	if session := sessionForUID(e.Sessions(t, namespace), uid, false); session != nil {
		return *session
	}
	t.Fatalf("no CaptureSession for Pod UID %s", uid)
	return kubecapv1.CaptureSession{}
}

func (e *clusterEnv) RunningSession(t *testing.T, namespace, uid string) kubecapv1.CaptureSession {
	t.Helper()
	if session := sessionForUID(e.Sessions(t, namespace), uid, true); session != nil && session.Status.SessionID != "" {
		return *session
	}
	t.Fatalf("no Running CaptureSession for Pod UID %s", uid)
	return kubecapv1.CaptureSession{}
}

func (e *clusterEnv) WaitForSession(t *testing.T, namespace, workload string) string {
	t.Helper()
	deadline := time.Now().Add(3 * time.Minute)
	for time.Now().Before(deadline) {
		for _, pod := range e.Pods(t, namespace, "app="+workload) {
			if !podReady(pod) {
				continue
			}
			if session := sessionForUID(e.Sessions(t, namespace), string(pod.UID), true); session != nil && session.Status.SessionID != "" {
				return string(pod.UID)
			}
		}
		time.Sleep(2 * time.Second)
	}
	t.Fatalf("timed out waiting for Running CaptureSession for %s/%s", namespace, workload)
	return ""
}

func (e *clusterEnv) WaitForPolicySession(t *testing.T, namespace, workload, policy, mode string) string {
	t.Helper()
	deadline := time.Now().Add(3 * time.Minute)
	for time.Now().Before(deadline) {
		for _, pod := range e.Pods(t, namespace, "app="+workload) {
			if !podReady(pod) {
				continue
			}
			for _, session := range e.Sessions(t, namespace) {
				if session.Spec.PolicyRef == policy && session.Spec.PodUID == string(pod.UID) && session.Status.Phase == "Running" && session.Status.SessionID != "" && session.Annotations["kubecap.io/config-hash"] == e.policyHashes[policy] && (mode == "" || session.Status.CaptureMode == mode) {
					return string(pod.UID)
				}
			}
		}
		time.Sleep(2 * time.Second)
	}
	t.Fatalf("timed out waiting for policy %s Running mode=%s Session for %s/%s", policy, mode, namespace, workload)
	return ""
}

func (e *clusterEnv) RolloutRestart(t *testing.T, namespace, workload string) {
	t.Helper()
	old := map[string]bool{}
	for _, pod := range e.Pods(t, namespace, "app="+workload) {
		old[string(pod.UID)] = true
	}
	e.rolloutUIDs[namespace+"/"+workload] = old
	e.Kubectl(t, nil, "-n", namespace, "rollout", "restart", "deployment/"+workload)
}

func (e *clusterEnv) WaitForNewSession(t *testing.T, namespace, workload, policy, oldUID string) string {
	t.Helper()
	deadline := time.Now().Add(3 * time.Minute)
	for time.Now().Before(deadline) {
		for _, pod := range e.Pods(t, namespace, "app="+workload) {
			if string(pod.UID) == oldUID || e.rolloutUIDs[namespace+"/"+workload][string(pod.UID)] || !podReady(pod) {
				continue
			}
			if session := sessionForUID(e.Sessions(t, namespace), string(pod.UID), true); session != nil && session.Spec.PolicyRef == policy && session.Status.SessionID != "" && session.Annotations["kubecap.io/config-hash"] == e.policyHashes[policy] {
				return string(pod.UID)
			}
		}
		time.Sleep(2 * time.Second)
	}
	t.Fatalf("timed out waiting for replacement %s/%s Session after rollout", namespace, workload)
	return ""
}

func (e *clusterEnv) AssertSessionMode(t *testing.T, podUID, mode string) {
	t.Helper()
	session := e.RunningSession(t, "shop", podUID)
	if session.Status.CaptureMode != mode {
		t.Fatalf("Session %s mode=%q, want %q (fallback=%q)", session.Name, session.Status.CaptureMode, mode, session.Status.FallbackReason)
	}
}

func (e *clusterEnv) WaitForMode(t *testing.T, uid, mode string) {
	t.Helper()
	deadline := time.Now().Add(2 * time.Minute)
	for time.Now().Before(deadline) {
		if session := sessionForUID(e.Sessions(t, "shop"), uid, true); session != nil && session.Status.CaptureMode == mode {
			return
		}
		time.Sleep(2 * time.Second)
	}
	t.Fatalf("Session for %s did not enter Running mode %s", uid, mode)
}

func (e *clusterEnv) WaitForGeneration(t *testing.T, uid, mode string, generation uint64) {
	t.Helper()
	deadline := time.Now().Add(3 * time.Minute)
	for time.Now().Before(deadline) {
		if session := sessionForUID(e.Sessions(t, "shop"), uid, true); session != nil && session.Status.CaptureMode == mode && session.Status.Generation >= generation {
			return
		}
		time.Sleep(2 * time.Second)
	}
	t.Fatalf("Session for %s did not reach mode=%s generation=%d", uid, mode, generation)
}

func (e *clusterEnv) WaitForCondition(t *testing.T, namespace, uid, reason, phase string) {
	t.Helper()
	deadline := time.Now().Add(2 * time.Minute)
	for time.Now().Before(deadline) {
		if session := sessionForUID(e.Sessions(t, namespace), uid, false); session != nil && session.Status.Phase == phase {
			for _, condition := range session.Status.Conditions {
				if condition.Type == "Ready" && condition.Status == metav1.ConditionFalse && condition.Reason == reason {
					return
				}
			}
		}
		time.Sleep(2 * time.Second)
	}
	t.Fatalf("Session for %s did not become phase=%s reason=%s", uid, phase, reason)
}

type packetDTO struct {
	ID        string `json:"id"`
	SessionID string `json:"sessionID"`
	Protocol  string `json:"protocol"`
	RawBase64 string `json:"rawBase64"`
}

func (e *clusterEnv) GenerateHTTP(t *testing.T, namespace, podUID string) {
	t.Helper()
	var podIP string
	for _, pod := range e.Pods(t, namespace, "app=web") {
		if string(pod.UID) == podUID {
			podIP = pod.Status.PodIP
			break
		}
	}
	if podIP == "" {
		t.Fatalf("no Pod IP for UID %s", podUID)
	}
	e.Kubectl(t, nil, "-n", namespace, "set", "env", "deployment/traffic", "HTTP_TARGET="+podIP+":8080")
	e.Kubectl(t, nil, "-n", namespace, "rollout", "status", "deployment/traffic", "--timeout=180s")
	defer func() {
		_, _ = e.kubectl(context.Background(), nil, "-n", namespace, "set", "env", "deployment/traffic", "HTTP_TARGET=web.shop.svc:8080")
		_, _ = e.kubectl(context.Background(), nil, "-n", namespace, "rollout", "status", "deployment/traffic", "--timeout=180s")
	}()
	// Multiple direct inter-Pod requests ensure that host-veth capture sees a
	// complete HTTP flow rather than kubectl's loopback port-forward traffic.
	time.Sleep(2 * time.Second)
}

func (e *clusterEnv) AssertPackets(t *testing.T, namespace, podUID, protocol string) {
	t.Helper()
	session := e.RunningSession(t, namespace, podUID)
	client := e.Login(t, "viewpayload", e.baseURL)
	deadline := time.Now().Add(90 * time.Second)
	for time.Now().Before(deadline) {
		if protocol == "HTTP" || protocol == "DNS" {
			queryProtocol := protocol
			if protocol == "HTTP" {
				queryProtocol = "HTTP/1.1"
			}
			response := client.Do(t, http.MethodGet, "/api/v1/protocol-messages", map[string]string{"namespace": namespace, "session": session.Status.SessionID, "protocol": queryProtocol, "generation": strconv.FormatUint(session.Status.Generation, 10), "limit": "10"}, nil)
			if response.Status == http.StatusOK {
				var result struct {
					Messages []json.RawMessage `json:"messages"`
				}
				if json.Unmarshal(response.Body, &result) == nil && len(result.Messages) > 0 {
					return
				}
			}
		} else if packets := client.PacketQueryAllowUnavailable(t, session.Status.SessionID, protocol, session.Status.Generation); len(packets) > 0 {
			return
		}
		time.Sleep(2 * time.Second)
	}
	t.Fatalf("no persisted %s traffic for Session %s (Pod UID %s)", protocol, session.Status.SessionID, podUID)
}

type apiResponse struct {
	Status int
	Header http.Header
	Body   []byte
}

type apiClient struct {
	base          *url.URL
	http          *http.Client
	csrf          string
	secureLogin   bool
	secureCookies []*http.Cookie
}

func (e *clusterEnv) Login(t *testing.T, serviceAccount, rawBase string) *apiClient {
	t.Helper()
	key := serviceAccount + "\x00" + rawBase
	if client := e.clients[key]; client != nil {
		return client
	}
	base, err := url.Parse(rawBase)
	if err != nil {
		t.Fatal(err)
	}
	jar, err := cookiejar.New(nil)
	if err != nil {
		t.Fatal(err)
	}
	client := &apiClient{base: base, http: &http.Client{Transport: e.transport, Jar: jar, Timeout: 30 * time.Second}}
	token := strings.TrimSpace(string(e.Kubectl(t, nil, "-n", "shop", "create", "token", serviceAccount, "--duration=1h")))
	body, _ := json.Marshal(map[string]string{"token": token})
	response := client.Do(t, http.MethodPost, "/api/v1/auth/token", nil, body)
	if response.Status != http.StatusOK {
		t.Fatalf("Token login for %s returned %d: %s", serviceAccount, response.Status, response.Body)
	}
	var result struct {
		CSRF string `json:"csrfToken"`
	}
	if err := json.Unmarshal(response.Body, &result); err != nil || result.CSRF == "" {
		t.Fatalf("Token login returned invalid CSRF response: %s", response.Body)
	}
	client.csrf = result.CSRF
	sessionSecure, csrfSecure := false, false
	for _, cookie := range (&http.Response{Header: response.Header}).Cookies() {
		if cookie.Secure {
			client.secureCookies = append(client.secureCookies, cookie)
		}
		if cookie.Name == "kubecap_session" {
			sessionSecure = cookie.Secure && cookie.HttpOnly && cookie.SameSite == http.SameSiteStrictMode
		}
		if cookie.Name == "kubecap_csrf" {
			csrfSecure = cookie.Secure && cookie.SameSite == http.SameSiteStrictMode
		}
	}
	client.secureLogin = sessionSecure && csrfSecure
	e.clients[key] = client
	return client
}

func isLoopbackHost(host string) bool {
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

func (c *apiClient) Do(t *testing.T, method, path string, query map[string]string, body []byte) apiResponse {
	t.Helper()
	endpoint := c.base.ResolveReference(&url.URL{Path: path})
	values := endpoint.Query()
	for key, value := range query {
		values.Set(key, value)
	}
	endpoint.RawQuery = values.Encode()
	request, err := http.NewRequestWithContext(context.Background(), method, endpoint.String(), bytes.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	if body != nil {
		request.Header.Set("Content-Type", "application/json")
	}
	request.Header.Set("Origin", c.base.Scheme+"://"+c.base.Host)
	if c.csrf != "" {
		request.Header.Set("X-CSRF-Token", c.csrf)
	}
	if c.base.Scheme == "http" && isLoopbackHost(c.base.Hostname()) {
		present := map[string]bool{}
		for _, cookie := range c.http.Jar.Cookies(c.base) {
			present[cookie.Name] = true
		}
		for _, cookie := range c.secureCookies {
			if !present[cookie.Name] {
				request.AddCookie(cookie)
			}
		}
	}
	response, err := c.http.Do(request)
	if err != nil {
		t.Fatalf("%s %s failed: %v", method, endpoint.Redacted(), err)
	}
	defer response.Body.Close()
	data, err := io.ReadAll(io.LimitReader(response.Body, 64<<20))
	if err != nil {
		t.Fatal(err)
	}
	return apiResponse{Status: response.StatusCode, Header: response.Header.Clone(), Body: data}
}

func (c *apiClient) PacketQueryAllowUnavailable(t *testing.T, session, protocol string, generation uint64) []packetDTO {
	t.Helper()
	query := map[string]string{"namespace": "shop", "session": session, "limit": "10", "generation": strconv.FormatUint(generation, 10)}
	if protocol != "" {
		query["protocol"] = protocol
	}
	response := c.Do(t, http.MethodGet, "/api/v1/packets", query, nil)
	if response.Status != http.StatusOK {
		return nil
	}
	var result struct {
		Packets []packetDTO `json:"packets"`
	}
	if err := json.Unmarshal(response.Body, &result); err != nil {
		t.Fatal(err)
	}
	return result.Packets
}

func (c *apiClient) PacketQuery(t *testing.T, session, protocol string) []packetDTO {
	t.Helper()
	query := map[string]string{"namespace": "shop", "session": session, "limit": "10"}
	if protocol != "" {
		query["protocol"] = protocol
	}
	response := c.Do(t, http.MethodGet, "/api/v1/packets", query, nil)
	if response.Status != http.StatusOK {
		t.Fatalf("packet query returned %d: %s", response.Status, response.Body)
	}
	var result struct {
		Packets []packetDTO `json:"packets"`
	}
	if err := json.Unmarshal(response.Body, &result); err != nil {
		t.Fatal(err)
	}
	return result.Packets
}

func (c *apiClient) PacketQueryGeneration(t *testing.T, session, protocol string, generation uint64) []packetDTO {
	t.Helper()
	response := c.Do(t, http.MethodGet, "/api/v1/packets", map[string]string{
		"namespace": "shop", "session": session, "protocol": protocol, "generation": strconv.FormatUint(generation, 10), "limit": "10",
	}, nil)
	if response.Status != http.StatusOK {
		t.Fatalf("current-generation packet query returned %d: %s", response.Status, response.Body)
	}
	var result struct {
		Packets []packetDTO `json:"packets"`
	}
	if err := json.Unmarshal(response.Body, &result); err != nil {
		t.Fatal(err)
	}
	return result.Packets
}

func (e *clusterEnv) Export(t *testing.T, client *apiClient, session string, generation uint64, from, to time.Time) apiResponse {
	t.Helper()
	query := map[string]string{"namespace": "shop", "session": session, "from": from.UTC().Format(time.RFC3339Nano), "to": to.UTC().Format(time.RFC3339Nano)}
	if generation != 0 {
		query["generation"] = strconv.FormatUint(generation, 10)
	}
	return client.Do(t, http.MethodGet, "/api/v1/export.pcap", query, nil)
}

func assertPCAP(t *testing.T, data []byte) {
	t.Helper()
	if len(data) < 24 {
		t.Fatalf("PCAP is only %d bytes", len(data))
	}
	magic := data[:4]
	valid := bytes.Equal(magic, []byte{0xd4, 0xc3, 0xb2, 0xa1}) || bytes.Equal(magic, []byte{0xa1, 0xb2, 0xc3, 0xd4}) || bytes.Equal(magic, []byte{0x4d, 0x3c, 0xb2, 0xa1}) || bytes.Equal(magic, []byte{0xa1, 0xb2, 0x3c, 0x4d})
	if !valid {
		t.Fatalf("invalid PCAP magic %x", magic)
	}
}

func (e *clusterEnv) TokenFile(t *testing.T, serviceAccount, directory string) string {
	t.Helper()
	token := strings.TrimSpace(string(e.Kubectl(t, nil, "-n", "shop", "create", "token", serviceAccount, "--duration=1h")))
	path := filepath.Join(directory, serviceAccount+".token")
	if err := os.WriteFile(path, []byte(token+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func (e *clusterEnv) CLI(t *testing.T, binary string, extraEnvironment []string, args ...string) string {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()
	allArgs := append([]string{"--kubeconfig", e.kubeconfig}, args...)
	command := exec.CommandContext(ctx, binary, allArgs...)
	command.Env = append(os.Environ(), extraEnvironment...)
	output, err := command.CombinedOutput()
	if err != nil {
		t.Fatalf("%s %s failed: %v\n%s", binary, strings.Join(args, " "), err, output)
	}
	return string(output)
}

func (e *clusterEnv) AssertWebForward(t *testing.T, binary string) {
	t.Helper()
	directory := t.TempDir()
	fakeOpen := filepath.Join(directory, "open")
	if runtime.GOOS == "darwin" {
		if err := os.WriteFile(fakeOpen, []byte("#!/bin/sh\nexit 0\n"), 0o700); err != nil {
			t.Fatal(err)
		}
	} else {
		fakeOpen = filepath.Join(directory, "xdg-open")
		if err := os.WriteFile(fakeOpen, []byte("#!/bin/sh\nexit 0\n"), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	command := exec.CommandContext(ctx, binary, "--kubeconfig", e.kubeconfig, "--namespace", "kubecap", "web", "--port", "0")
	command.Env = append(os.Environ(), "PATH="+directory+string(os.PathListSeparator)+os.Getenv("PATH"))
	stdout, err := command.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	var stderr bytes.Buffer
	command.Stderr = &stderr
	if err := command.Start(); err != nil {
		t.Fatal(err)
	}
	scanner := bufio.NewScanner(stdout)
	var target string
	for scanner.Scan() {
		line := scanner.Text()
		if strings.Contains(line, "KubeCAP web UI:") {
			fields := strings.Fields(line)
			target = fields[len(fields)-1]
			break
		}
	}
	if target == "" {
		cancel()
		_ = command.Wait()
		t.Fatalf("web command printed no loopback URL: %s", stderr.String())
	}
	parsed, err := url.Parse(target)
	if err != nil || parsed.Scheme != "http" || parsed.Hostname() != "127.0.0.1" {
		t.Fatalf("web URL is not numeric localhost HTTP: %q", target)
	}
	client := &http.Client{Timeout: 20 * time.Second}
	response, err := client.Get(target)
	if err != nil {
		cancel()
		_ = command.Wait()
		t.Fatalf("localhost web request failed: %v; stderr=%s", err, stderr.String())
	}
	body, _ := io.ReadAll(io.LimitReader(response.Body, 1<<20))
	_ = response.Body.Close()
	if response.StatusCode != http.StatusOK || !bytes.Contains(bytes.ToLower(body), []byte("<html")) {
		t.Fatalf("localhost UI returned %d and %d bytes; stderr=%s", response.StatusCode, len(body), stderr.String())
	}
	local := e.Login(t, "viewpayload", target)
	apiResponse := local.Do(t, http.MethodGet, "/api/v1/sessions", map[string]string{"namespace": "shop"}, nil)
	if apiResponse.Status != http.StatusOK {
		t.Fatalf("localhost Token login/session listing returned %d: %s", apiResponse.Status, apiResponse.Body)
	}
	cancel()
	_ = command.Wait()
}

func (e *clusterEnv) FreshAgentWithInvalidBPF(t *testing.T, node string) {
	t.Helper()
	originalImage := strings.TrimSpace(string(e.Kubectl(t, nil, "-n", "kubecap", "get", "daemonset/kubecap-agent", "-o", "jsonpath={.spec.template.spec.containers[0].image}")))
	oldAgent := e.AgentOnNode(t, node)
	patch := `{"spec":{"updateStrategy":{"type":"OnDelete"},"template":{"spec":{"containers":[{"name":"agent","image":"kubecap-e2e-agent-invalid-bpf:test"}]}}}}`
	e.Kubectl(t, nil, "-n", "kubecap", "patch", "daemonset/kubecap-agent", "--type=strategic", "--patch", patch)
	e.Kubectl(t, nil, "-n", "kubecap", "delete", "pod", oldAgent.Name, "--wait=false")
	e.WaitForNewAgent(t, oldAgent.Name, node)
	t.Cleanup(func() {
		current := e.AgentOnNode(t, node)
		restore := fmt.Sprintf(`{"spec":{"updateStrategy":{"type":"OnDelete"},"template":{"spec":{"containers":[{"name":"agent","image":%q}]}}}}`, originalImage)
		e.Kubectl(t, nil, "-n", "kubecap", "patch", "daemonset/kubecap-agent", "--type=strategic", "--patch", restore)
		e.Kubectl(t, nil, "-n", "kubecap", "delete", "pod", current.Name, "--wait=false")
		e.WaitForNewAgent(t, current.Name, node)
		e.Kubectl(t, nil, "-n", "kubecap", "patch", "daemonset/kubecap-agent", "--type=merge", "--patch", `{"spec":{"updateStrategy":{"type":"RollingUpdate"}}}`)
	})
}

func (e *clusterEnv) AgentOnNode(t *testing.T, node string) corev1.Pod {
	t.Helper()
	for _, pod := range e.Pods(t, "kubecap", "app.kubernetes.io/name=kubecap-agent") {
		if pod.Spec.NodeName == node && podReady(pod) {
			return pod
		}
	}
	t.Fatalf("no Ready Agent on node %s", node)
	return corev1.Pod{}
}

func (e *clusterEnv) WaitForNewAgent(t *testing.T, oldName, node string) {
	t.Helper()
	deadline := time.Now().Add(3 * time.Minute)
	for time.Now().Before(deadline) {
		for _, pod := range e.Pods(t, "kubecap", "app.kubernetes.io/name=kubecap-agent") {
			if pod.Spec.NodeName == node && pod.Name != oldName && podReady(pod) {
				return
			}
		}
		time.Sleep(2 * time.Second)
	}
	t.Fatalf("no replacement Ready Agent on node %s", node)
}

func (e *clusterEnv) TCFilters(t *testing.T, agent string) string {
	t.Helper()
	script := `for path in /sys/class/net/*; do dev=${path##*/}; echo "DEVICE $dev"; tc filter show dev "$dev" ingress; tc filter show dev "$dev" egress; done`
	output := e.Kubectl(t, nil, "-n", "kubecap", "exec", agent, "--", "sh", "-c", script)
	return string(output)
}

func (e *clusterEnv) WaitForAPIDrops(t *testing.T, client *apiClient, sessionID string, minimum uint64) {
	t.Helper()
	deadline := time.Now().Add(90 * time.Second)
	for time.Now().Before(deadline) {
		response := client.Do(t, http.MethodGet, "/api/v1/sessions", map[string]string{"namespace": "shop"}, nil)
		if response.Status == http.StatusOK {
			var result struct {
				Sessions []kubecapv1.CaptureSession `json:"sessions"`
			}
			if json.Unmarshal(response.Body, &result) == nil {
				for _, session := range result.Sessions {
					if session.Status.SessionID == sessionID && session.Status.Dropped >= minimum && session.Status.Dropped == e.Session(t, "shop", session.Spec.PodUID).Status.Dropped {
						return
					}
				}
			}
		}
		time.Sleep(2 * time.Second)
	}
	t.Fatalf("API/UI drops for Session %s did not reach and match Kubernetes counter %d", sessionID, minimum)
}
