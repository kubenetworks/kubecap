// Package platformtls owns the URI-SAN certificate authority shared by the
// Server and node Agents. Helm deliberately declares only the empty Secret:
// text/template certificate helpers cannot express the fixed SPIFFE URI SANs.
package platformtls

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/pem"
	"fmt"
	"math/big"
	"net/url"
	"reflect"
	"time"

	agentrpc "github.com/kubenetworks/kubecap/internal/agent/rpc"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/util/retry"
)

const (
	defaultCertificateLifetime = 90 * 24 * time.Hour
	defaultCALifetime          = 10 * 365 * 24 * time.Hour
	defaultRenewBefore         = 30 * 24 * time.Hour

	phaseAnnotation            = "kubecap.io/tls-phase"
	trustFingerprintAnnotation = "kubecap.io/tls-trust"
	certFingerprintAnnotation  = "kubecap.io/tls-cert"

	phaseStable = "stable"
	phaseTrust  = "trust"
	phaseLeaves = "leaves"
)

type leafSpecification struct {
	certKey, keyKey string
	commonName      string
	identity        string
	usage           x509.ExtKeyUsage
}

// leafSpecifications is the single source of truth for issuance, validation,
// renewal, and recovery of both workload identities.
var leafSpecifications = []leafSpecification{
	{certKey: "tls.crt", keyKey: "tls.key", commonName: "kubecap-agent", identity: agentrpc.AgentURI, usage: x509.ExtKeyUsageServerAuth},
	{certKey: "client.crt", keyKey: "client.key", commonName: "kubecap-server", identity: agentrpc.ServerURI, usage: x509.ExtKeyUsageClientAuth},
}

// Manager preserves a release's CA and atomically refreshes its shared Secret.
// ServerName and AgentName enable Ready-pod gates; names are empty only in
// focused tests, where each persisted phase advances on the next Ensure.
type Manager struct {
	Client     kubernetes.Interface
	Namespace  string
	SecretName string
	ServerName string
	AgentName  string
	Now        func() time.Time
}

// Ensure reconciles at most one persisted rotation phase per call. All rollout
// annotations are derived from the current Secret, so a retry or process restart
// resumes precisely after the last successful Kubernetes write.
func (m *Manager) Ensure(ctx context.Context) error {
	if m.Client == nil || m.Namespace == "" || m.SecretName == "" {
		return fmt.Errorf("platform TLS requires a Kubernetes client, namespace, and Secret name")
	}
	now := time.Now
	if m.Now != nil {
		now = m.Now
	}
	return retry.RetryOnConflict(retry.DefaultRetry, func() error {
		secret, err := m.Client.CoreV1().Secrets(m.Namespace).Get(ctx, m.SecretName, metav1.GetOptions{})
		create := apierrors.IsNotFound(err)
		if create {
			secret = &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Name: m.SecretName, Namespace: m.Namespace}, Type: corev1.SecretTypeOpaque}
		} else if err != nil {
			return err
		}
		original := secret.DeepCopy()
		if secret.Data == nil {
			secret.Data = make(map[string][]byte)
		}
		if secret.Annotations == nil {
			secret.Annotations = make(map[string]string)
		}

		bundle, err := parseCABundle(secret.Data["ca.crt"])
		if err != nil {
			return err
		}
		if len(bundle) == 0 {
			if err := initializeSecret(secret, now()); err != nil {
				return err
			}
			return m.persistAndRoll(ctx, secret, original, create)
		}

		currentCA, currentKey, keyErr := matchingCA(bundle, secret.Data["ca.key"])
		if keyErr != nil {
			// A parseable CA certificate remains useful trust even if its private
			// key was lost. Publish a staged replacement instead of refusing to boot.
			if err := startCARotation(secret, bundle, now()); err != nil {
				return err
			}
			return m.persistAndRoll(ctx, secret, original, create)
		}

		phase := persistedPhase(secret, bundle, currentCA)
		if phase == phaseStable && len(bundle) == 1 && now().Add(defaultRenewBefore).After(currentCA.NotAfter) {
			if err := startCARotation(secret, bundle, now()); err != nil {
				return err
			}
			return m.persistAndRoll(ctx, secret, original, create)
		}

		switch phase {
		case phaseStable:
			if len(bundle) != 1 {
				return fmt.Errorf("stable platform TLS state must contain exactly one CA")
			}
			if leavesNeedRenewal(secret.Data, currentCA, now()) {
				if err := issueLeaves(secret.Data, currentCA, currentKey, now()); err != nil {
					return err
				}
			}
			secret.Annotations[phaseAnnotation] = phaseStable
			return m.persistAndRoll(ctx, secret, original, create)
		case phaseTrust:
			if len(bundle) < 2 {
				return fmt.Errorf("trust rotation phase requires old and new CA certificates")
			}
			// Re-encode every parsed certificate instead of concatenating raw PEM,
			// which may lack a trailing newline after external edits.
			secret.Data["ca.crt"] = encodeCABundle(bundle)
			secret.Annotations[phaseAnnotation] = phaseTrust
			if err := m.persistAndRoll(ctx, secret, original, create); err != nil {
				return err
			}
			ready, err := m.readyPodsUse(ctx, rolloutAnnotations(secret))
			if err != nil || !ready {
				return err
			}
			// Only combined-trust/old-leaf pods are running here. Issuing new-CA
			// leaves now keeps every mixed old/new peer pair mutually verifiable.
			if err := issueLeaves(secret.Data, currentCA, currentKey, now()); err != nil {
				return err
			}
			secret.Annotations[phaseAnnotation] = phaseLeaves
			return m.persistAndRoll(ctx, secret, original, false)
		case phaseLeaves:
			if leavesNeedRenewal(secret.Data, currentCA, now()) {
				if err := issueLeaves(secret.Data, currentCA, currentKey, now()); err != nil {
					return err
				}
			}
			secret.Annotations[phaseAnnotation] = phaseLeaves
			if err := m.persistAndRoll(ctx, secret, original, create); err != nil {
				return err
			}
			ready, err := m.readyPodsUse(ctx, rolloutAnnotations(secret))
			if err != nil || !ready {
				return err
			}
			secret.Data["ca.crt"] = encodeCertificate(currentCA)
			secret.Annotations[phaseAnnotation] = phaseStable
			return m.persistAndRoll(ctx, secret, original, false)
		default:
			return fmt.Errorf("unknown platform TLS rotation phase %q", phase)
		}
	})
}

func initializeSecret(secret *corev1.Secret, now time.Time) error {
	ca, key, err := generateCA(now)
	if err != nil {
		return err
	}
	secret.Data["ca.crt"] = encodeCertificate(ca)
	secret.Data["ca.key"] = encodePrivateKey(key)
	if err := issueLeaves(secret.Data, ca, key, now); err != nil {
		return err
	}
	secret.Annotations[phaseAnnotation] = phaseStable
	return nil
}

func startCARotation(secret *corev1.Secret, oldBundle []*x509.Certificate, now time.Time) error {
	newCA, newKey, err := generateCA(now)
	if err != nil {
		return err
	}
	// Old leaves deliberately remain untouched throughout phaseTrust.
	secret.Data["ca.crt"] = encodeCABundle(append(oldBundle, newCA))
	secret.Data["ca.key"] = encodePrivateKey(newKey)
	secret.Annotations[phaseAnnotation] = phaseTrust
	return nil
}

func persistedPhase(secret *corev1.Secret, bundle []*x509.Certificate, currentCA *x509.Certificate) string {
	phase := secret.Annotations[phaseAnnotation]
	if phase == phaseTrust || phase == phaseLeaves {
		return phase
	}
	if len(bundle) > 1 {
		// Upgrade safely from Task 17 Secrets which predated explicit phases.
		if leavesSignedBy(secret.Data, currentCA) {
			return phaseLeaves
		}
		return phaseTrust
	}
	return phaseStable
}

func (m *Manager) persistAndRoll(ctx context.Context, secret, original *corev1.Secret, create bool) error {
	if err := m.writeSecretIfChanged(ctx, secret, original, create); err != nil {
		return err
	}
	return m.syncWorkloads(ctx, rolloutAnnotations(secret))
}

func (m *Manager) writeSecretIfChanged(ctx context.Context, secret, original *corev1.Secret, create bool) error {
	if !create && reflect.DeepEqual(original.Data, secret.Data) &&
		reflect.DeepEqual(original.StringData, secret.StringData) && reflect.DeepEqual(original.Annotations, secret.Annotations) {
		return nil
	}
	// secret retains the original object's resourceVersion. A concurrent change
	// therefore conflicts and is refetched; no second GET can copy a newer RV onto
	// this stale object and silently discard concurrent metadata.
	var err error
	if create {
		_, err = m.Client.CoreV1().Secrets(m.Namespace).Create(ctx, secret, metav1.CreateOptions{})
	} else {
		_, err = m.Client.CoreV1().Secrets(m.Namespace).Update(ctx, secret, metav1.UpdateOptions{})
	}
	return err
}

func rolloutAnnotations(secret *corev1.Secret) map[string]string {
	return map[string]string{
		phaseAnnotation:            secret.Annotations[phaseAnnotation],
		trustFingerprintAnnotation: dataFingerprint(secret.Data["ca.crt"]),
		certFingerprintAnnotation:  pairFingerprint(secret.Data["tls.crt"], secret.Data["client.crt"]),
	}
}

func generateCA(now time.Time) (*x509.Certificate, *ecdsa.PrivateKey, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, nil, err
	}
	serial, err := randomSerial()
	if err != nil {
		return nil, nil, err
	}
	template := &x509.Certificate{
		SerialNumber: serial, Subject: pkix.Name{CommonName: "KubeCAP platform CA"},
		NotBefore: now.Add(-5 * time.Minute), NotAfter: now.Add(defaultCALifetime),
		IsCA: true, BasicConstraintsValid: true,
		KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageCRLSign | x509.KeyUsageDigitalSignature,
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		return nil, nil, err
	}
	certificate, err := x509.ParseCertificate(der)
	return certificate, key, err
}

func issueLeaves(data map[string][]byte, ca *x509.Certificate, key *ecdsa.PrivateKey, now time.Time) error {
	for _, specification := range leafSpecifications {
		certificate, privateKey, err := issueLeaf(ca, key, specification, now)
		if err != nil {
			return err
		}
		data[specification.certKey], data[specification.keyKey] = certificate, privateKey
	}
	return nil
}

func issueLeaf(ca *x509.Certificate, caKey *ecdsa.PrivateKey, specification leafSpecification, now time.Time) ([]byte, []byte, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, nil, err
	}
	serial, err := randomSerial()
	if err != nil {
		return nil, nil, err
	}
	uri, err := url.Parse(specification.identity)
	if err != nil {
		return nil, nil, err
	}
	notAfter := now.Add(defaultCertificateLifetime)
	if ca.NotAfter.Before(notAfter) {
		notAfter = ca.NotAfter
	}
	template := &x509.Certificate{
		SerialNumber: serial, Subject: pkix.Name{CommonName: specification.commonName}, URIs: []*url.URL{uri},
		NotBefore: now.Add(-5 * time.Minute), NotAfter: notAfter,
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{specification.usage},
		BasicConstraintsValid: true,
	}
	der, err := x509.CreateCertificate(rand.Reader, template, ca, &key.PublicKey, caKey)
	if err != nil {
		return nil, nil, err
	}
	return encodeCertificateDER(der), encodePrivateKey(key), nil
}

func leavesNeedRenewal(data map[string][]byte, ca *x509.Certificate, now time.Time) bool {
	for _, specification := range leafSpecifications {
		if leafNeedsRenewal(data[specification.certKey], data[specification.keyKey], ca, specification.identity, specification.usage, now) {
			return true
		}
	}
	return false
}

func leavesSignedBy(data map[string][]byte, ca *x509.Certificate) bool {
	for _, specification := range leafSpecifications {
		block, _ := pem.Decode(data[specification.certKey])
		if block == nil {
			return false
		}
		certificate, err := x509.ParseCertificate(block.Bytes)
		if err != nil || certificate.CheckSignatureFrom(ca) != nil || agentrpc.VerifyURI(certificate, specification.identity) != nil {
			return false
		}
	}
	return true
}

func leafNeedsRenewal(certPEM, keyPEM []byte, ca *x509.Certificate, identity string, usage x509.ExtKeyUsage, now time.Time) bool {
	if len(certPEM) == 0 || len(keyPEM) == 0 || now.Add(defaultRenewBefore).After(ca.NotAfter) {
		return true
	}
	pair, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil || len(pair.Certificate) == 0 {
		return true
	}
	certificate, err := x509.ParseCertificate(pair.Certificate[0])
	if err != nil || agentrpc.VerifyURI(certificate, identity) != nil || now.Add(defaultRenewBefore).After(certificate.NotAfter) {
		return true
	}
	roots := x509.NewCertPool()
	roots.AddCert(ca)
	_, err = certificate.Verify(x509.VerifyOptions{Roots: roots, CurrentTime: now, KeyUsages: []x509.ExtKeyUsage{usage}})
	return err != nil
}

func parseCABundle(data []byte) ([]*x509.Certificate, error) {
	if len(data) == 0 {
		return nil, nil
	}
	var certificates []*x509.Certificate
	for len(bytes.TrimSpace(data)) != 0 {
		block, rest := pem.Decode(data)
		if block == nil || block.Type != "CERTIFICATE" {
			return nil, fmt.Errorf("platform TLS CA bundle contains invalid PEM")
		}
		certificate, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			return nil, fmt.Errorf("parse platform TLS CA: %w", err)
		}
		if !certificate.IsCA {
			return nil, fmt.Errorf("platform TLS bundle contains a non-CA certificate")
		}
		certificates = append(certificates, certificate)
		data = rest
	}
	return certificates, nil
}

func matchingCA(bundle []*x509.Certificate, keyPEM []byte) (*x509.Certificate, *ecdsa.PrivateKey, error) {
	block, _ := pem.Decode(keyPEM)
	if block == nil {
		return nil, nil, fmt.Errorf("platform TLS CA private key is missing or invalid")
	}
	key, err := x509.ParseECPrivateKey(block.Bytes)
	if err != nil {
		return nil, nil, fmt.Errorf("parse platform TLS CA private key: %w", err)
	}
	for i := len(bundle) - 1; i >= 0; i-- {
		public, ok := bundle[i].PublicKey.(*ecdsa.PublicKey)
		if ok && public.Equal(&key.PublicKey) {
			return bundle[i], key, nil
		}
	}
	return nil, nil, fmt.Errorf("platform TLS CA private key matches no CA certificate")
}

func (m *Manager) syncWorkloads(ctx context.Context, annotations map[string]string) error {
	if err := m.rollAgents(ctx, annotations); err != nil {
		return err
	}
	return m.rollServer(ctx, annotations)
}

func (m *Manager) rollServer(ctx context.Context, annotations map[string]string) error {
	if m.ServerName == "" {
		return nil
	}
	if err := retry.RetryOnConflict(retry.DefaultRetry, func() error {
		deployment, err := m.Client.AppsV1().Deployments(m.Namespace).Get(ctx, m.ServerName, metav1.GetOptions{})
		if err != nil {
			return err
		}
		if !setTemplateAnnotations(&deployment.Spec.Template, annotations) {
			return nil
		}
		_, err = m.Client.AppsV1().Deployments(m.Namespace).Update(ctx, deployment, metav1.UpdateOptions{})
		return err
	}); err != nil {
		return fmt.Errorf("roll Server for certificate update: %w", err)
	}
	return nil
}

func (m *Manager) rollAgents(ctx context.Context, annotations map[string]string) error {
	if m.AgentName == "" {
		return nil
	}
	if err := retry.RetryOnConflict(retry.DefaultRetry, func() error {
		daemonSet, err := m.Client.AppsV1().DaemonSets(m.Namespace).Get(ctx, m.AgentName, metav1.GetOptions{})
		if err != nil {
			return err
		}
		if !setTemplateAnnotations(&daemonSet.Spec.Template, annotations) {
			return nil
		}
		_, err = m.Client.AppsV1().DaemonSets(m.Namespace).Update(ctx, daemonSet, metav1.UpdateOptions{})
		return err
	}); err != nil {
		return fmt.Errorf("roll Agents for certificate update: %w", err)
	}
	return nil
}

func setTemplateAnnotations(template *corev1.PodTemplateSpec, annotations map[string]string) bool {
	changed := false
	for key, value := range annotations {
		if template.Annotations[key] != value {
			changed = true
		}
	}
	if !changed {
		return false
	}
	if template.Annotations == nil {
		template.Annotations = map[string]string{}
	}
	for key, value := range annotations {
		template.Annotations[key] = value
	}
	return true
}

func (m *Manager) readyPodsUse(ctx context.Context, annotations map[string]string) (bool, error) {
	if m.ServerName == "" && m.AgentName == "" {
		return true, nil
	}
	for _, name := range []string{m.ServerName, m.AgentName} {
		if name == "" {
			continue
		}
		ready, err := m.workloadReadyPodsUse(ctx, name, annotations)
		if err != nil || !ready {
			return false, err
		}
	}
	return true, nil
}

func (m *Manager) workloadReadyPodsUse(ctx context.Context, name string, annotations map[string]string) (bool, error) {
	pods, err := m.Client.CoreV1().Pods(m.Namespace).List(ctx, metav1.ListOptions{LabelSelector: "app.kubernetes.io/name=" + name})
	if err != nil {
		return false, err
	}
	if len(pods.Items) == 0 {
		return false, nil
	}
	activePods := 0
	for _, pod := range pods.Items {
		if pod.DeletionTimestamp != nil {
			continue
		}
		activePods++
		readyCondition := false
		for _, condition := range pod.Status.Conditions {
			if condition.Type == corev1.PodReady && condition.Status == corev1.ConditionTrue {
				readyCondition = true
				break
			}
		}
		if pod.Status.Phase != corev1.PodRunning || !readyCondition {
			return false, nil
		}
		for key, value := range annotations {
			if pod.Annotations[key] != value {
				return false, nil
			}
		}
	}
	return activePods > 0, nil
}

func dataFingerprint(data []byte) string {
	digest := sha256.Sum256(data)
	return hex.EncodeToString(digest[:])
}

func pairFingerprint(first, second []byte) string {
	digest := sha256.New()
	_, _ = digest.Write(first)
	_, _ = digest.Write([]byte{0})
	_, _ = digest.Write(second)
	return hex.EncodeToString(digest.Sum(nil))
}

func randomSerial() (*big.Int, error) {
	limit := new(big.Int).Lsh(big.NewInt(1), 128)
	return rand.Int(rand.Reader, limit)
}

func encodeCABundle(certificates []*x509.Certificate) []byte {
	var bundle bytes.Buffer
	for _, certificate := range certificates {
		bundle.Write(encodeCertificate(certificate))
	}
	return bundle.Bytes()
}

func encodeCertificate(certificate *x509.Certificate) []byte {
	return encodeCertificateDER(certificate.Raw)
}

func encodeCertificateDER(der []byte) []byte {
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
}

func encodePrivateKey(key *ecdsa.PrivateKey) []byte {
	der, _ := x509.MarshalECPrivateKey(key)
	return pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: der})
}
