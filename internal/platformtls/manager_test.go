package platformtls

import (
	"context"
	"crypto/x509"
	"encoding/pem"
	"reflect"
	"testing"
	"time"

	agentrpc "github.com/kubenetworks/kubecap/internal/agent/rpc"
	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/client-go/kubernetes/fake"
)

func TestEnsureIsIdempotentAndIssuesFixedURIIdentities(t *testing.T) {
	now := time.Date(2026, time.November, 30, 0, 0, 0, 0, time.UTC)
	client := fake.NewClientset(&corev1.Secret{ObjectMeta: metav1.ObjectMeta{Name: "kubecap-mtls", Namespace: "kubecap-system"}})
	manager := &Manager{Client: client, Namespace: "kubecap-system", SecretName: "kubecap-mtls", Now: func() time.Time { return now }}
	if err := manager.Ensure(context.Background()); err != nil {
		t.Fatalf("Ensure: %v", err)
	}
	first := getSecret(t, client)
	if err := manager.Ensure(context.Background()); err != nil {
		t.Fatalf("second Ensure: %v", err)
	}
	second := getSecret(t, client)
	if !reflect.DeepEqual(first.Data, second.Data) {
		t.Fatal("Ensure rewrote valid certificates")
	}

	agentCertificate := parseCertificate(t, second.Data["tls.crt"])
	serverCertificate := parseCertificate(t, second.Data["client.crt"])
	if err := agentrpc.VerifyURI(agentCertificate, agentrpc.AgentURI); err != nil {
		t.Fatalf("Agent identity: %v", err)
	}
	if err := agentrpc.VerifyURI(serverCertificate, agentrpc.ServerURI); err != nil {
		t.Fatalf("Server identity: %v", err)
	}
	if err := agentrpc.VerifyURI(agentCertificate, agentrpc.ServerURI); err == nil {
		t.Fatal("Agent certificate unexpectedly has the Server identity")
	}
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(second.Data["ca.crt"]) {
		t.Fatal("could not parse CA bundle")
	}
	if _, err := agentCertificate.Verify(x509.VerifyOptions{Roots: roots, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}, CurrentTime: now}); err != nil {
		t.Fatalf("Agent certificate does not verify for server auth: %v", err)
	}
	if _, err := serverCertificate.Verify(x509.VerifyOptions{Roots: roots, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}, CurrentTime: now}); err != nil {
		t.Fatalf("Server certificate does not verify for client auth: %v", err)
	}
}

func TestEnsureRenewsLeafCertificatesAndRetainsCA(t *testing.T) {
	now := time.Date(2026, time.November, 30, 0, 0, 0, 0, time.UTC)
	client := fake.NewClientset()
	manager := &Manager{Client: client, Namespace: "kubecap-system", SecretName: "kubecap-mtls", Now: func() time.Time { return now }}
	if err := manager.Ensure(context.Background()); err != nil {
		t.Fatal(err)
	}
	first := getSecret(t, client)
	oldAgent := parseCertificate(t, first.Data["tls.crt"])
	oldServer := parseCertificate(t, first.Data["client.crt"])

	now = now.Add(61 * 24 * time.Hour)
	if err := manager.Ensure(context.Background()); err != nil {
		t.Fatal(err)
	}
	renewed := getSecret(t, client)
	if string(renewed.Data["ca.crt"]) != string(first.Data["ca.crt"]) || string(renewed.Data["ca.key"]) != string(first.Data["ca.key"]) {
		t.Fatal("leaf renewal replaced the CA")
	}
	if parseCertificate(t, renewed.Data["tls.crt"]).SerialNumber.Cmp(oldAgent.SerialNumber) == 0 {
		t.Fatal("Agent certificate was not renewed")
	}
	if parseCertificate(t, renewed.Data["client.crt"]).SerialNumber.Cmp(oldServer.SerialNumber) == 0 {
		t.Fatal("Server certificate was not renewed")
	}
}

func TestEnsureRenewalRollsWorkloadsWithoutChangingCA(t *testing.T) {
	now := time.Date(2026, time.November, 30, 0, 0, 0, 0, time.UTC)
	client := fake.NewClientset(
		&appsv1.Deployment{ObjectMeta: metav1.ObjectMeta{Name: "kubecap-server", Namespace: "kubecap-system"}},
		&appsv1.DaemonSet{ObjectMeta: metav1.ObjectMeta{Name: "kubecap-agent", Namespace: "kubecap-system"}},
	)
	manager := &Manager{Client: client, Namespace: "kubecap-system", SecretName: "kubecap-mtls", ServerName: "kubecap-server", AgentName: "kubecap-agent", Now: func() time.Time { return now }}
	if err := manager.Ensure(context.Background()); err != nil {
		t.Fatal(err)
	}
	initial := getSecret(t, client)
	now = now.Add(61 * 24 * time.Hour)
	if err := manager.Ensure(context.Background()); err != nil {
		t.Fatal(err)
	}
	deployment, _ := client.AppsV1().Deployments("kubecap-system").Get(context.Background(), "kubecap-server", metav1.GetOptions{})
	daemonSet, _ := client.AppsV1().DaemonSets("kubecap-system").Get(context.Background(), "kubecap-agent", metav1.GetOptions{})
	if deployment.Spec.Template.Annotations["kubecap.io/tls-cert"] == "" || daemonSet.Spec.Template.Annotations["kubecap.io/tls-cert"] == "" {
		t.Fatal("leaf renewal did not roll both workloads")
	}
	if string(getSecret(t, client).Data["ca.crt"]) != string(initial.Data["ca.crt"]) {
		t.Fatal("leaf renewal changed the CA")
	}
}

func TestEnsureCARotationUsesTwoPhaseTrustBundle(t *testing.T) {
	now := time.Date(2026, time.November, 30, 0, 0, 0, 0, time.UTC)
	client := fake.NewClientset()
	manager := &Manager{Client: client, Namespace: "kubecap-system", SecretName: "kubecap-mtls", Now: func() time.Time { return now }}
	if err := manager.Ensure(context.Background()); err != nil {
		t.Fatal(err)
	}
	initial := getSecret(t, client)
	oldCA := parseCertificate(t, initial.Data["ca.crt"])

	// Default CA lifetime is ten years; enter its final thirty-day window.
	now = now.Add(3630 * 24 * time.Hour)
	if err := manager.Ensure(context.Background()); err != nil {
		t.Fatalf("start rotation: %v", err)
	}
	rotating := getSecret(t, client)
	bundle := parseCertificates(t, rotating.Data["ca.crt"])
	if len(bundle) != 2 {
		t.Fatalf("rotation trust bundle has %d CAs, want old and new; old expiry=%s now=%s retained-old=%v", len(bundle), oldCA.NotAfter, now, len(bundle) == 1 && bundle[0].Equal(oldCA))
	}
	if !bundle[0].Equal(oldCA) {
		t.Fatal("rotation did not preserve the old CA in the trust bundle")
	}
	currentAgent := parseCertificate(t, rotating.Data["tls.crt"])
	oldRoots := x509.NewCertPool()
	oldRoots.AddCert(oldCA)
	if _, err := currentAgent.Verify(x509.VerifyOptions{Roots: oldRoots, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}, CurrentTime: now}); err == nil {
		t.Fatal("Agent certificate was not reissued by the new CA")
	}

	if err := manager.Ensure(context.Background()); err != nil {
		t.Fatalf("finish rotation: %v", err)
	}
	completed := getSecret(t, client)
	finalBundle := parseCertificates(t, completed.Data["ca.crt"])
	if len(finalBundle) != 1 {
		t.Fatalf("completed rotation still has %d CA certificates", len(finalBundle))
	}
	if finalBundle[0].Equal(oldCA) {
		t.Fatal("completed rotation retained the old CA")
	}
	roots := x509.NewCertPool()
	roots.AddCert(finalBundle[0])
	if _, err := parseCertificate(t, completed.Data["tls.crt"]).Verify(x509.VerifyOptions{Roots: roots, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}, CurrentTime: now}); err != nil {
		t.Fatalf("current certificate is not trusted after rotation: %v", err)
	}
}

func TestEnsureResumesRotationRollout(t *testing.T) {
	now := time.Date(2026, time.November, 30, 0, 0, 0, 0, time.UTC)
	client := fake.NewClientset()
	manager := &Manager{Client: client, Namespace: "kubecap-system", SecretName: "kubecap-mtls", Now: func() time.Time { return now }}
	if err := manager.Ensure(context.Background()); err != nil {
		t.Fatal(err)
	}
	now = now.Add(3630 * 24 * time.Hour)
	if err := manager.Ensure(context.Background()); err != nil {
		t.Fatal(err)
	}
	// Model a restart after the combined bundle was persisted but before the
	// rollout annotations were written.
	for _, object := range []runtime.Object{
		&appsv1.Deployment{ObjectMeta: metav1.ObjectMeta{Name: "kubecap-server", Namespace: "kubecap-system"}},
		&appsv1.DaemonSet{ObjectMeta: metav1.ObjectMeta{Name: "kubecap-agent", Namespace: "kubecap-system"}},
	} {
		if err := client.Tracker().Add(object); err != nil {
			t.Fatal(err)
		}
	}
	manager.ServerName = "kubecap-server"
	manager.AgentName = "kubecap-agent"
	if err := manager.Ensure(context.Background()); err != nil {
		t.Fatal(err)
	}
	deployment, _ := client.AppsV1().Deployments("kubecap-system").Get(context.Background(), "kubecap-server", metav1.GetOptions{})
	daemonSet, _ := client.AppsV1().DaemonSets("kubecap-system").Get(context.Background(), "kubecap-agent", metav1.GetOptions{})
	if daemonSet.Spec.Template.Annotations["kubecap.io/tls-ca"] == "" || deployment.Spec.Template.Annotations["kubecap.io/tls-ca"] != "" {
		t.Fatal("interrupted CA rotation did not safely resume Agent-first rollout")
	}
	if len(parseCertificates(t, getSecret(t, client).Data["ca.crt"])) != 2 {
		t.Fatal("resume removed old trust before replacement pods existed")
	}
}

func TestEnsureCARotationRollsAgentsBeforeServer(t *testing.T) {
	now := time.Date(2026, time.November, 30, 0, 0, 0, 0, time.UTC)
	client := fake.NewClientset(
		&appsv1.Deployment{ObjectMeta: metav1.ObjectMeta{Name: "kubecap-server", Namespace: "kubecap-system"}},
		&appsv1.DaemonSet{ObjectMeta: metav1.ObjectMeta{Name: "kubecap-agent", Namespace: "kubecap-system"}},
	)
	manager := &Manager{Client: client, Namespace: "kubecap-system", SecretName: "kubecap-mtls", ServerName: "kubecap-server", AgentName: "kubecap-agent", Now: func() time.Time { return now }}
	if err := manager.Ensure(context.Background()); err != nil {
		t.Fatal(err)
	}
	now = now.Add(3630 * 24 * time.Hour)
	if err := manager.Ensure(context.Background()); err != nil {
		t.Fatal(err)
	}
	agent, _ := client.AppsV1().DaemonSets("kubecap-system").Get(context.Background(), "kubecap-agent", metav1.GetOptions{})
	server, _ := client.AppsV1().Deployments("kubecap-system").Get(context.Background(), "kubecap-server", metav1.GetOptions{})
	agentFingerprint := agent.Spec.Template.Annotations["kubecap.io/tls-ca"]
	if agentFingerprint == "" || server.Spec.Template.Annotations["kubecap.io/tls-ca"] != "" {
		t.Fatalf("rotation rollout order is Agent then Server: Agent=%q Server=%q", agentFingerprint, server.Spec.Template.Annotations["kubecap.io/tls-ca"])
	}
	agentPod := &corev1.Pod{ObjectMeta: metav1.ObjectMeta{Name: "agent-new", Namespace: "kubecap-system", Labels: map[string]string{"app.kubernetes.io/name": "kubecap-agent"}, Annotations: map[string]string{"kubecap.io/tls-ca": agentFingerprint, "kubecap.io/tls-cert": agent.Spec.Template.Annotations["kubecap.io/tls-cert"]}}}
	if err := client.Tracker().Add(agentPod); err != nil {
		t.Fatal(err)
	}
	if err := manager.Ensure(context.Background()); err != nil {
		t.Fatal(err)
	}
	server, _ = client.AppsV1().Deployments("kubecap-system").Get(context.Background(), "kubecap-server", metav1.GetOptions{})
	if server.Spec.Template.Annotations["kubecap.io/tls-ca"] != agentFingerprint {
		t.Fatal("Server did not roll after all Agents used the new chain")
	}
	if len(parseCertificates(t, getSecret(t, client).Data["ca.crt"])) != 2 {
		t.Fatal("old trust removed before the new Server pod existed")
	}
	serverPod := &corev1.Pod{ObjectMeta: metav1.ObjectMeta{Name: "server-new", Namespace: "kubecap-system", Labels: map[string]string{"app.kubernetes.io/name": "kubecap-server"}, Annotations: server.Spec.Template.Annotations}}
	if err := client.Tracker().Add(serverPod); err != nil {
		t.Fatal(err)
	}
	if err := manager.Ensure(context.Background()); err != nil {
		t.Fatal(err)
	}
	if len(parseCertificates(t, getSecret(t, client).Data["ca.crt"])) != 1 {
		t.Fatal("old trust was not pruned after Agent and Server rollout")
	}
}

func TestEnsureCARotationWaitsForRolledPods(t *testing.T) {
	now := time.Date(2026, time.November, 30, 0, 0, 0, 0, time.UTC)
	client := fake.NewClientset(
		&appsv1.Deployment{ObjectMeta: metav1.ObjectMeta{Name: "kubecap-server", Namespace: "kubecap-system"}},
		&appsv1.DaemonSet{ObjectMeta: metav1.ObjectMeta{Name: "kubecap-agent", Namespace: "kubecap-system"}},
	)
	manager := &Manager{
		Client: client, Namespace: "kubecap-system", SecretName: "kubecap-mtls",
		ServerName: "kubecap-server", AgentName: "kubecap-agent", Now: func() time.Time { return now },
	}
	if err := manager.Ensure(context.Background()); err != nil {
		t.Fatal(err)
	}
	now = now.Add(3630 * 24 * time.Hour)
	if err := manager.Ensure(context.Background()); err != nil {
		t.Fatal(err)
	}
	if len(parseCertificates(t, getSecret(t, client).Data["ca.crt"])) != 2 {
		t.Fatal("rotation did not publish a combined bundle")
	}
	// No pod carries the new CA fingerprint yet, so cleanup must not remove the
	// old trust root even on a subsequent Ensure.
	if err := manager.Ensure(context.Background()); err != nil {
		t.Fatal(err)
	}
	if len(parseCertificates(t, getSecret(t, client).Data["ca.crt"])) != 2 {
		t.Fatal("old CA removed before Agent and Server pods rolled")
	}
}

func getSecret(t *testing.T, client *fake.Clientset) *corev1.Secret {
	t.Helper()
	secret, err := client.CoreV1().Secrets("kubecap-system").Get(context.Background(), "kubecap-mtls", metav1.GetOptions{})
	if err != nil {
		t.Fatal(err)
	}
	return secret
}

func parseCertificate(t *testing.T, data []byte) *x509.Certificate {
	t.Helper()
	certificates := parseCertificates(t, data)
	if len(certificates) != 1 {
		t.Fatalf("got %d certificates, want 1", len(certificates))
	}
	return certificates[0]
}

func parseCertificates(t *testing.T, data []byte) []*x509.Certificate {
	t.Helper()
	var certificates []*x509.Certificate
	for len(data) > 0 {
		var block *pem.Block
		block, data = pem.Decode(data)
		if block == nil {
			t.Fatal("invalid PEM data")
		}
		certificate, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			t.Fatal(err)
		}
		certificates = append(certificates, certificate)
	}
	return certificates
}
