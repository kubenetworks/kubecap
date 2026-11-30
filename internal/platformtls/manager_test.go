package platformtls

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"net"
	"reflect"
	"testing"
	"time"

	agentrpc "github.com/kubenetworks/kubecap/internal/agent/rpc"
	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/client-go/kubernetes/fake"
	ktesting "k8s.io/client-go/testing"
)

var testStart = time.Date(2026, time.November, 30, 0, 0, 0, 0, time.UTC)

func TestEnsureIsIdempotentAndIssuesFixedURIIdentities(t *testing.T) {
	now := testStart
	client := fake.NewClientset(&corev1.Secret{ObjectMeta: metav1.ObjectMeta{Name: "kubecap-mtls", Namespace: "kubecap-system"}})
	manager := testManager(client, &now, false)
	if err := manager.Ensure(context.Background()); err != nil {
		t.Fatalf("Ensure: %v", err)
	}
	first := getSecret(t, client)
	if err := manager.Ensure(context.Background()); err != nil {
		t.Fatalf("second Ensure: %v", err)
	}
	second := getSecret(t, client)
	if !reflect.DeepEqual(first.Data, second.Data) || !reflect.DeepEqual(first.Annotations, second.Annotations) {
		t.Fatal("Ensure rewrote valid certificates or rotation state")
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
	now := testStart
	client := fake.NewClientset()
	manager := testManager(client, &now, false)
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
	now := testStart
	client := fake.NewClientset()
	manager := testManager(client, &now, true)
	if err := manager.Ensure(context.Background()); err != nil {
		t.Fatal(err)
	}
	initial := getSecret(t, client)
	oldFingerprint := templateAnnotations(t, client, "kubecap-server")["kubecap.io/tls-cert"]
	now = now.Add(61 * 24 * time.Hour)
	if err := manager.Ensure(context.Background()); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"kubecap-server", "kubecap-agent"} {
		fingerprint := templateAnnotations(t, client, name)["kubecap.io/tls-cert"]
		if fingerprint == "" || fingerprint == oldFingerprint {
			t.Fatalf("%s did not receive renewed certificate fingerprint", name)
		}
	}
	if string(getSecret(t, client).Data["ca.crt"]) != string(initial.Data["ca.crt"]) {
		t.Fatal("leaf renewal changed the CA")
	}
}

func TestEnsureCARotationPersistsThreePhases(t *testing.T) {
	now := testStart
	client := fake.NewClientset()
	manager := testManager(client, &now, false)
	if err := manager.Ensure(context.Background()); err != nil {
		t.Fatal(err)
	}
	initial := getSecret(t, client).DeepCopy()
	oldCA := parseCertificate(t, initial.Data["ca.crt"])
	now = now.Add(3630 * 24 * time.Hour)

	if err := manager.Ensure(context.Background()); err != nil {
		t.Fatalf("publish trust: %v", err)
	}
	trust := getSecret(t, client).DeepCopy()
	assertPhase(t, trust, "trust")
	assertCertificatePair(t, trust, initial)
	bundle := parseCertificates(t, trust.Data["ca.crt"])
	if len(bundle) != 2 || !bundle[0].Equal(oldCA) {
		t.Fatal("trust phase did not preserve old CA followed by new CA")
	}

	if err := manager.Ensure(context.Background()); err != nil {
		t.Fatalf("issue leaves: %v", err)
	}
	leaves := getSecret(t, client).DeepCopy()
	assertPhase(t, leaves, "leaves")
	if bytes.Equal(leaves.Data["tls.crt"], initial.Data["tls.crt"]) || bytes.Equal(leaves.Data["client.crt"], initial.Data["client.crt"]) {
		t.Fatal("leaves phase retained old leaves")
	}
	oldRoots := x509.NewCertPool()
	oldRoots.AddCert(oldCA)
	if _, err := parseCertificate(t, leaves.Data["tls.crt"]).Verify(x509.VerifyOptions{Roots: oldRoots, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}, CurrentTime: now}); err == nil {
		t.Fatal("leaves phase did not issue a new-CA Agent certificate")
	}

	if err := manager.Ensure(context.Background()); err != nil {
		t.Fatalf("prune: %v", err)
	}
	stable := getSecret(t, client).DeepCopy()
	assertPhase(t, stable, "stable")
	finalBundle := parseCertificates(t, stable.Data["ca.crt"])
	if len(finalBundle) != 1 || finalBundle[0].Equal(oldCA) {
		t.Fatal("stable phase did not prune exactly the old CA")
	}
	if !reflect.DeepEqual(stable.Data["tls.crt"], leaves.Data["tls.crt"]) || !reflect.DeepEqual(stable.Data["client.crt"], leaves.Data["client.crt"]) {
		t.Fatal("pruning changed the new leaves")
	}
	if err := manager.Ensure(context.Background()); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(stable.Data, getSecret(t, client).Data) {
		t.Fatal("stable Ensure was not idempotent")
	}
}

func TestEnsureCARotationWaitsForReadyPodsAtEachPhase(t *testing.T) {
	now := testStart
	client := fake.NewClientset()
	manager := testManager(client, &now, true)
	if err := manager.Ensure(context.Background()); err != nil {
		t.Fatal(err)
	}
	now = now.Add(3630 * 24 * time.Hour)
	if err := manager.Ensure(context.Background()); err != nil {
		t.Fatal(err)
	}
	trust := getSecret(t, client).DeepCopy()
	assertPhase(t, trust, "trust")
	if err := manager.Ensure(context.Background()); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(trust.Data, getSecret(t, client).Data) {
		t.Fatal("trust advanced without Ready replacement pods")
	}
	putReadyPhasePods(t, client)

	if err := manager.Ensure(context.Background()); err != nil {
		t.Fatal(err)
	}
	leaves := getSecret(t, client).DeepCopy()
	assertPhase(t, leaves, "leaves")
	if bytes.Equal(leaves.Data["tls.crt"], trust.Data["tls.crt"]) {
		t.Fatal("Ready trust pods did not permit new leaves")
	}
	if err := manager.Ensure(context.Background()); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(leaves.Data, getSecret(t, client).Data) {
		t.Fatal("leaves advanced while old-phase pods remained")
	}
	putReadyPhasePods(t, client)

	if err := manager.Ensure(context.Background()); err != nil {
		t.Fatal(err)
	}
	assertPhase(t, getSecret(t, client), "stable")
	if len(parseCertificates(t, getSecret(t, client).Data["ca.crt"])) != 1 {
		t.Fatal("old CA was not pruned after Ready new-leaf pods")
	}
}

func TestEnsureRotationRequiresActiveRunningReadyPods(t *testing.T) {
	for _, test := range []struct {
		name        string
		terminating bool
		phase       corev1.PodPhase
	}{
		{name: "terminating", terminating: true, phase: corev1.PodRunning},
		{name: "not running", phase: corev1.PodPending},
	} {
		t.Run(test.name, func(t *testing.T) {
			now := testStart
			client := fake.NewClientset()
			manager := testManager(client, &now, true)
			if err := manager.Ensure(context.Background()); err != nil {
				t.Fatal(err)
			}
			now = now.Add(3630 * 24 * time.Hour)
			if err := manager.Ensure(context.Background()); err != nil {
				t.Fatal(err)
			}
			for _, name := range []string{"kubecap-server", "kubecap-agent"} {
				pod := &corev1.Pod{
					ObjectMeta: metav1.ObjectMeta{Name: "unready-" + name, Namespace: "kubecap-system", Labels: map[string]string{"app.kubernetes.io/name": name}, Annotations: templateAnnotations(t, client, name)},
					Status:     corev1.PodStatus{Phase: test.phase, Conditions: []corev1.PodCondition{{Type: corev1.PodReady, Status: corev1.ConditionTrue}}},
				}
				if test.terminating {
					deleted := metav1.NewTime(now)
					pod.DeletionTimestamp = &deleted
				}
				if _, err := client.CoreV1().Pods("kubecap-system").Create(context.Background(), pod, metav1.CreateOptions{}); err != nil {
					t.Fatal(err)
				}
			}
			if err := manager.Ensure(context.Background()); err != nil {
				t.Fatal(err)
			}
			assertPhase(t, getSecret(t, client), "trust")
		})
	}
}

func TestEnsureResumesRotationRolloutAfterRestart(t *testing.T) {
	now := testStart
	client := fake.NewClientset()
	manager := testManager(client, &now, false)
	if err := manager.Ensure(context.Background()); err != nil {
		t.Fatal(err)
	}
	now = now.Add(3630 * 24 * time.Hour)
	if err := manager.Ensure(context.Background()); err != nil {
		t.Fatal(err)
	}
	// Persisted trust phase exists, but no invocation-local renewal state or pod
	// template annotation survives a process restart.
	manager.ServerName = "kubecap-server"
	manager.AgentName = "kubecap-agent"
	for _, object := range []runtime.Object{
		&appsv1.Deployment{ObjectMeta: metav1.ObjectMeta{Name: "kubecap-server", Namespace: "kubecap-system"}},
		&appsv1.DaemonSet{ObjectMeta: metav1.ObjectMeta{Name: "kubecap-agent", Namespace: "kubecap-system"}},
	} {
		if err := client.Tracker().Add(object); err != nil {
			t.Fatal(err)
		}
	}
	if err := manager.Ensure(context.Background()); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"kubecap-server", "kubecap-agent"} {
		if templateAnnotations(t, client, name)["kubecap.io/tls-phase"] != "trust" {
			t.Fatalf("%s did not recover persisted trust rollout", name)
		}
	}
	assertPhase(t, getSecret(t, client), "trust")
}

func TestEnsureRenewalRolloutRecoversAfterWorkloadUpdateFailure(t *testing.T) {
	now := testStart
	client := fake.NewClientset()
	manager := testManager(client, &now, true)
	if err := manager.Ensure(context.Background()); err != nil {
		t.Fatal(err)
	}
	now = now.Add(61 * 24 * time.Hour)
	failServer := true
	client.PrependReactor("update", "deployments", func(ktesting.Action) (bool, runtime.Object, error) {
		if failServer {
			return true, nil, errors.New("injected Deployment update failure")
		}
		return false, nil, nil
	})
	if err := manager.Ensure(context.Background()); err == nil {
		t.Fatal("expected injected workload update failure")
	}
	failServer = false
	oldFingerprint := templateAnnotations(t, client, "kubecap-server")["kubecap.io/tls-cert"]
	if err := manager.Ensure(context.Background()); err != nil {
		t.Fatal(err)
	}
	newFingerprint := templateAnnotations(t, client, "kubecap-server")["kubecap.io/tls-cert"]
	if newFingerprint == "" || newFingerprint == oldFingerprint {
		t.Fatal("restart failed to derive pending leaf rollout from persisted Secret")
	}
}

func TestEnsureSecretRecreationRollsExistingWorkloads(t *testing.T) {
	now := testStart
	client := fake.NewClientset()
	manager := testManager(client, &now, true)
	if err := manager.Ensure(context.Background()); err != nil {
		t.Fatal(err)
	}
	oldFingerprint := templateAnnotations(t, client, "kubecap-server")["kubecap.io/tls-cert"]
	secret := getSecret(t, client)
	secret.Data = nil
	secret.Annotations = nil
	if _, err := client.CoreV1().Secrets(secret.Namespace).Update(context.Background(), secret, metav1.UpdateOptions{}); err != nil {
		t.Fatal(err)
	}
	if err := manager.Ensure(context.Background()); err != nil {
		t.Fatal(err)
	}
	if len(parseCertificates(t, getSecret(t, client).Data["ca.crt"])) != 1 {
		t.Fatal("recreated Secret was not initialized")
	}
	if fingerprint := templateAnnotations(t, client, "kubecap-server")["kubecap.io/tls-cert"]; fingerprint == "" || fingerprint == oldFingerprint {
		t.Fatal("Secret recreation did not roll workloads onto replacement identities")
	}
}

func TestEnsureBadCAPrivateKeyStartsStagedRotation(t *testing.T) {
	for _, test := range []struct {
		name string
		key  func(*testing.T) []byte
	}{
		{name: "missing", key: func(*testing.T) []byte { return nil }},
		{name: "corrupt", key: func(*testing.T) []byte { return []byte("not PEM") }},
		{name: "mismatched", key: func(t *testing.T) []byte {
			_, key, err := generateCA(testStart)
			if err != nil {
				t.Fatal(err)
			}
			return encodePrivateKey(key)
		}},
	} {
		t.Run(test.name, func(t *testing.T) {
			now := testStart
			client := fake.NewClientset()
			manager := testManager(client, &now, true)
			if err := manager.Ensure(context.Background()); err != nil {
				t.Fatal(err)
			}
			initial := getSecret(t, client).DeepCopy()
			secret := getSecret(t, client)
			secret.Data["ca.key"] = test.key(t)
			if _, err := client.CoreV1().Secrets(secret.Namespace).Update(context.Background(), secret, metav1.UpdateOptions{}); err != nil {
				t.Fatal(err)
			}
			if err := manager.Ensure(context.Background()); err != nil {
				t.Fatalf("bad CA key must trigger rotation, not outage: %v", err)
			}
			rotating := getSecret(t, client).DeepCopy()
			assertPhase(t, rotating, "trust")
			assertCertificatePair(t, rotating, initial)
			bundle := parseCertificates(t, rotating.Data["ca.crt"])
			if len(bundle) != 2 || !bundle[0].Equal(parseCertificate(t, initial.Data["ca.crt"])) {
				t.Fatal("forced rotation did not retain parseable old trust")
			}
			if err := manager.Ensure(context.Background()); err != nil {
				t.Fatal(err)
			}
			if !reflect.DeepEqual(rotating.Data, getSecret(t, client).Data) {
				t.Fatal("repeated forced rotation Ensure was not idempotent while pods were pending")
			}
		})
	}
}

func TestEnsureRotationReencodesPEMWithoutTrailingNewline(t *testing.T) {
	now := testStart
	client := fake.NewClientset()
	manager := testManager(client, &now, true)
	if err := manager.Ensure(context.Background()); err != nil {
		t.Fatal(err)
	}
	initial := getSecret(t, client).DeepCopy()
	secret := getSecret(t, client)
	secret.Data["ca.crt"] = bytes.TrimSpace(secret.Data["ca.crt"])
	if _, err := client.CoreV1().Secrets(secret.Namespace).Update(context.Background(), secret, metav1.UpdateOptions{}); err != nil {
		t.Fatal(err)
	}
	now = now.Add(3630 * 24 * time.Hour)
	if err := manager.Ensure(context.Background()); err != nil {
		t.Fatal(err)
	}
	rotating := getSecret(t, client)
	if !bytes.HasSuffix(rotating.Data["ca.crt"], []byte("\n")) || len(parseCertificates(t, rotating.Data["ca.crt"])) != 2 {
		t.Fatal("combined CA bundle is not independently re-encoded valid PEM")
	}
	assertCertificatePair(t, rotating, initial)
}

func TestEnsureRenewalUsesOneGetAndOriginalResourceVersion(t *testing.T) {
	now := testStart
	client := fake.NewClientset(&corev1.Secret{ObjectMeta: metav1.ObjectMeta{Name: "kubecap-mtls", Namespace: "kubecap-system", ResourceVersion: "7"}})
	manager := testManager(client, &now, false)
	if err := manager.Ensure(context.Background()); err != nil {
		t.Fatal(err)
	}
	now = now.Add(61 * 24 * time.Hour)
	client.ClearActions()
	if err := manager.Ensure(context.Background()); err != nil {
		t.Fatal(err)
	}
	gets, updates := 0, 0
	for _, action := range client.Actions() {
		if action.GetResource().Resource != "secrets" {
			continue
		}
		switch action.GetVerb() {
		case "get":
			gets++
		case "update":
			updates++
			if object := action.(ktesting.UpdateAction).GetObject().(*corev1.Secret); object.ResourceVersion != "7" {
				t.Fatalf("update ResourceVersion = %q, want original 7", object.ResourceVersion)
			}
		}
	}
	if gets != 1 || updates != 1 {
		t.Fatalf("Secret gets=%d updates=%d, want one original-snapshot update", gets, updates)
	}
}

func TestEnsureConflictPreservesConcurrentMetadata(t *testing.T) {
	now := testStart
	client := fake.NewClientset(&corev1.Secret{ObjectMeta: metav1.ObjectMeta{Name: "kubecap-mtls", Namespace: "kubecap-system", ResourceVersion: "7"}})
	manager := testManager(client, &now, false)
	if err := manager.Ensure(context.Background()); err != nil {
		t.Fatal(err)
	}
	now = now.Add(61 * 24 * time.Hour)
	gvr := corev1.SchemeGroupVersion.WithResource("secrets")
	injected := false
	client.PrependReactor("get", "secrets", func(ktesting.Action) (bool, runtime.Object, error) {
		if injected {
			return false, nil, nil
		}
		injected = true
		object, err := client.Tracker().Get(gvr, "kubecap-system", "kubecap-mtls")
		if err != nil {
			return true, nil, err
		}
		stale := object.(*corev1.Secret).DeepCopy()
		concurrent := stale.DeepCopy()
		concurrent.ResourceVersion = "8"
		concurrent.Labels = map[string]string{"preserve": "concurrent"}
		if err := client.Tracker().Update(gvr, concurrent, "kubecap-system"); err != nil {
			return true, nil, err
		}
		return true, stale, nil
	})
	conflicts := 0
	client.PrependReactor("update", "secrets", func(action ktesting.Action) (bool, runtime.Object, error) {
		secret := action.(ktesting.UpdateAction).GetObject().(*corev1.Secret)
		if secret.ResourceVersion != "8" {
			conflicts++
			return true, nil, apierrors.NewConflict(schema.GroupResource{Resource: "secrets"}, secret.Name, errors.New("stale Secret"))
		}
		return false, nil, nil
	})
	if err := manager.Ensure(context.Background()); err != nil {
		t.Fatal(err)
	}
	if conflicts == 0 || getSecret(t, client).Labels["preserve"] != "concurrent" {
		t.Fatal("concurrent metadata update was overwritten instead of causing conflict/refetch")
	}
}

func TestEnsureMixedOldAndNewLeavesCompleteMutualTLSHandshakes(t *testing.T) {
	now := testStart
	client := fake.NewClientset()
	manager := testManager(client, &now, false)
	if err := manager.Ensure(context.Background()); err != nil {
		t.Fatal(err)
	}
	initial := getSecret(t, client).DeepCopy()
	secret := getSecret(t, client)
	secret.Data["ca.key"] = []byte("corrupt")
	if _, err := client.CoreV1().Secrets(secret.Namespace).Update(context.Background(), secret, metav1.UpdateOptions{}); err != nil {
		t.Fatal(err)
	}
	if err := manager.Ensure(context.Background()); err != nil {
		t.Fatal(err)
	}
	trust := getSecret(t, client).DeepCopy()
	assertPhase(t, trust, "trust")
	assertCertificatePair(t, trust, initial)
	assertTLSHandshake(t, trust.Data["ca.crt"], initial.Data["tls.crt"], initial.Data["tls.key"], initial.Data["client.crt"], initial.Data["client.key"], now)

	if err := manager.Ensure(context.Background()); err != nil {
		t.Fatal(err)
	}
	leaves := getSecret(t, client).DeepCopy()
	assertPhase(t, leaves, "leaves")
	for _, test := range []struct {
		name             string
		agent, serverCli *corev1.Secret
	}{
		{name: "old Agent new Server client", agent: initial, serverCli: leaves},
		{name: "new Agent old Server client", agent: leaves, serverCli: initial},
		{name: "new Agent new Server client", agent: leaves, serverCli: leaves},
	} {
		t.Run(test.name, func(t *testing.T) {
			assertTLSHandshake(t, leaves.Data["ca.crt"], test.agent.Data["tls.crt"], test.agent.Data["tls.key"], test.serverCli.Data["client.crt"], test.serverCli.Data["client.key"], now)
		})
	}
}

func testManager(client *fake.Clientset, now *time.Time, workloads bool) *Manager {
	manager := &Manager{Client: client, Namespace: "kubecap-system", SecretName: "kubecap-mtls", Now: func() time.Time { return *now }}
	if workloads {
		manager.ServerName = "kubecap-server"
		manager.AgentName = "kubecap-agent"
		for _, object := range []runtime.Object{
			&appsv1.Deployment{ObjectMeta: metav1.ObjectMeta{Name: "kubecap-server", Namespace: "kubecap-system"}},
			&appsv1.DaemonSet{ObjectMeta: metav1.ObjectMeta{Name: "kubecap-agent", Namespace: "kubecap-system"}},
		} {
			if err := client.Tracker().Add(object); err != nil {
				panic(err)
			}
		}
	}
	return manager
}

func assertPhase(t *testing.T, secret *corev1.Secret, phase string) {
	t.Helper()
	if secret.Annotations["kubecap.io/tls-phase"] != phase {
		t.Fatalf("phase = %q, want %q", secret.Annotations["kubecap.io/tls-phase"], phase)
	}
}

func assertCertificatePair(t *testing.T, got, want *corev1.Secret) {
	t.Helper()
	for _, key := range []string{"tls.crt", "tls.key", "client.crt", "client.key"} {
		if !bytes.Equal(got.Data[key], want.Data[key]) {
			t.Fatalf("%s changed during trust-only phase", key)
		}
	}
}

func templateAnnotations(t *testing.T, client *fake.Clientset, name string) map[string]string {
	t.Helper()
	if name == "kubecap-server" {
		workload, err := client.AppsV1().Deployments("kubecap-system").Get(context.Background(), name, metav1.GetOptions{})
		if err != nil {
			t.Fatal(err)
		}
		return workload.Spec.Template.Annotations
	}
	workload, err := client.AppsV1().DaemonSets("kubecap-system").Get(context.Background(), name, metav1.GetOptions{})
	if err != nil {
		t.Fatal(err)
	}
	return workload.Spec.Template.Annotations
}

func putReadyPhasePods(t *testing.T, client *fake.Clientset) {
	t.Helper()
	for _, name := range []string{"kubecap-server", "kubecap-agent"} {
		_ = client.CoreV1().Pods("kubecap-system").Delete(context.Background(), "ready-"+name, metav1.DeleteOptions{})
		pod := &corev1.Pod{
			ObjectMeta: metav1.ObjectMeta{Name: "ready-" + name, Namespace: "kubecap-system", Labels: map[string]string{"app.kubernetes.io/name": name}, Annotations: templateAnnotations(t, client, name)},
			Status:     corev1.PodStatus{Phase: corev1.PodRunning, Conditions: []corev1.PodCondition{{Type: corev1.PodReady, Status: corev1.ConditionTrue}}},
		}
		if _, err := client.CoreV1().Pods("kubecap-system").Create(context.Background(), pod, metav1.CreateOptions{}); err != nil {
			t.Fatal(err)
		}
	}
}

func assertTLSHandshake(t *testing.T, caPEM, agentCert, agentKey, clientCert, clientKey []byte, now time.Time) {
	t.Helper()
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(caPEM) {
		t.Fatal("invalid trust bundle")
	}
	agentPair, err := tls.X509KeyPair(agentCert, agentKey)
	if err != nil {
		t.Fatal(err)
	}
	clientPair, err := tls.X509KeyPair(clientCert, clientKey)
	if err != nil {
		t.Fatal(err)
	}
	verify := func(raw [][]byte, uri string, usage x509.ExtKeyUsage) error {
		if len(raw) == 0 {
			return errors.New("peer sent no certificate")
		}
		certificate, err := x509.ParseCertificate(raw[0])
		if err != nil {
			return err
		}
		if _, err := certificate.Verify(x509.VerifyOptions{Roots: roots, CurrentTime: now, KeyUsages: []x509.ExtKeyUsage{usage}}); err != nil {
			return err
		}
		return agentrpc.VerifyURI(certificate, uri)
	}
	serverConfig := &tls.Config{
		Certificates: []tls.Certificate{agentPair}, ClientCAs: roots, ClientAuth: tls.RequireAndVerifyClientCert, MinVersion: tls.VersionTLS12,
		VerifyPeerCertificate: func(_ [][]byte, chains [][]*x509.Certificate) error {
			if len(chains) == 0 || len(chains[0]) == 0 {
				return errors.New("Server client has no verified chain")
			}
			return agentrpc.VerifyURI(chains[0][0], agentrpc.ServerURI)
		},
	}
	clientConfig := &tls.Config{
		Certificates: []tls.Certificate{clientPair}, MinVersion: tls.VersionTLS12, InsecureSkipVerify: true,
		VerifyPeerCertificate: func(raw [][]byte, _ [][]*x509.Certificate) error {
			return verify(raw, agentrpc.AgentURI, x509.ExtKeyUsageServerAuth)
		},
	}
	serverConn, clientConn := net.Pipe()
	defer serverConn.Close()
	defer clientConn.Close()
	server := tls.Server(serverConn, serverConfig)
	clientTLS := tls.Client(clientConn, clientConfig)
	results := make(chan error, 2)
	go func() { results <- server.Handshake() }()
	go func() { results <- clientTLS.Handshake() }()
	for range 2 {
		select {
		case err := <-results:
			if err != nil {
				t.Fatalf("mixed-chain mutual TLS handshake: %v", err)
			}
		case <-time.After(5 * time.Second):
			t.Fatal("mixed-chain mutual TLS handshake timed out")
		}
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
	for len(bytes.TrimSpace(data)) > 0 {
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
