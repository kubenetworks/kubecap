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
	caFingerprintAnnotation    = "kubecap.io/tls-ca"
	certFingerprintAnnotation  = "kubecap.io/tls-cert"
)

// Manager preserves a release's CA and atomically refreshes its shared Secret.
// ServerName and AgentName enable rollout-aware CA cleanup; tests and small
// embedding users may leave them empty to complete rotation on the next Ensure.
type Manager struct {
	Client     kubernetes.Interface
	Namespace  string
	SecretName string
	ServerName string
	AgentName  string
	Now        func() time.Time
}

// Ensure is safe to call at every Server start and periodically thereafter.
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
		if secret.Data == nil {
			secret.Data = make(map[string][]byte)
		}

		bundle, err := parseCABundle(secret.Data["ca.crt"])
		if err != nil {
			return err
		}
		var currentCA *x509.Certificate
		var currentKey *ecdsa.PrivateKey
		if len(bundle) != 0 {
			currentCA, currentKey, err = matchingCA(bundle, secret.Data["ca.key"])
			if err != nil {
				return err
			}
		}
		rotation := currentCA == nil || now().Add(defaultRenewBefore).After(currentCA.NotAfter)
		if rotation {
			oldBundle := append([]byte(nil), secret.Data["ca.crt"]...)
			currentCA, currentKey, err = generateCA(now())
			if err != nil {
				return err
			}
			if len(oldBundle) == 0 {
				secret.Data["ca.crt"] = encodeCertificate(currentCA)
			} else {
				secret.Data["ca.crt"] = append(oldBundle, encodeCertificate(currentCA)...)
			}
			secret.Data["ca.key"] = encodePrivateKey(currentKey)
			if err := issueLeaves(secret.Data, currentCA, currentKey, now()); err != nil {
				return err
			}
			if err := m.writeSecret(ctx, secret, create); err != nil {
				return err
			}
			if len(oldBundle) != 0 {
				_, err := m.advanceCARotation(ctx, map[string]string{
					caFingerprintAnnotation: caFingerprint(currentCA), certFingerprintAnnotation: dataFingerprint(secret.Data["tls.crt"]),
				})
				return err
			}
			return nil
		}

		renewed := false
		if leafNeedsRenewal(secret.Data["tls.crt"], secret.Data["tls.key"], currentCA, agentrpc.AgentURI, x509.ExtKeyUsageServerAuth, now()) ||
			leafNeedsRenewal(secret.Data["client.crt"], secret.Data["client.key"], currentCA, agentrpc.ServerURI, x509.ExtKeyUsageClientAuth, now()) {
			if err := issueLeaves(secret.Data, currentCA, currentKey, now()); err != nil {
				return err
			}
			renewed = true
		}
		if len(bundle) > 1 {
			rolled, err := m.advanceCARotation(ctx, map[string]string{
				caFingerprintAnnotation: caFingerprint(currentCA), certFingerprintAnnotation: dataFingerprint(secret.Data["tls.crt"]),
			})
			if err != nil {
				return err
			}
			if rolled {
				secret.Data["ca.crt"] = encodeCertificate(currentCA)
			}
			return m.writeSecretIfChanged(ctx, secret)
		}
		if err := m.writeSecretIfChanged(ctx, secret); err != nil {
			return err
		}
		if renewed {
			return m.rollWorkloads(ctx, map[string]string{
				caFingerprintAnnotation: caFingerprint(currentCA), certFingerprintAnnotation: dataFingerprint(secret.Data["tls.crt"]),
			})
		}
		return nil
	})
}

func (m *Manager) writeSecret(ctx context.Context, secret *corev1.Secret, create bool) error {
	var err error
	if create {
		_, err = m.Client.CoreV1().Secrets(m.Namespace).Create(ctx, secret, metav1.CreateOptions{})
	} else {
		_, err = m.Client.CoreV1().Secrets(m.Namespace).Update(ctx, secret, metav1.UpdateOptions{})
	}
	return err
}

func (m *Manager) writeSecretIfChanged(ctx context.Context, secret *corev1.Secret) error {
	current, err := m.Client.CoreV1().Secrets(m.Namespace).Get(ctx, m.SecretName, metav1.GetOptions{})
	if err != nil {
		return err
	}
	if reflect.DeepEqual(current.Data, secret.Data) && reflect.DeepEqual(current.StringData, secret.StringData) {
		return nil
	}
	secret.ResourceVersion = current.ResourceVersion
	return m.writeSecret(ctx, secret, false)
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
	agentCert, agentKey, err := issueLeaf(ca, key, "kubecap-agent", agentrpc.AgentURI, x509.ExtKeyUsageServerAuth, now)
	if err != nil {
		return err
	}
	serverCert, serverKey, err := issueLeaf(ca, key, "kubecap-server", agentrpc.ServerURI, x509.ExtKeyUsageClientAuth, now)
	if err != nil {
		return err
	}
	data["tls.crt"], data["tls.key"] = agentCert, agentKey
	data["client.crt"], data["client.key"] = serverCert, serverKey
	return nil
}

func issueLeaf(ca *x509.Certificate, caKey *ecdsa.PrivateKey, commonName, identity string, usage x509.ExtKeyUsage, now time.Time) ([]byte, []byte, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, nil, err
	}
	serial, err := randomSerial()
	if err != nil {
		return nil, nil, err
	}
	uri, err := url.Parse(identity)
	if err != nil {
		return nil, nil, err
	}
	notAfter := now.Add(defaultCertificateLifetime)
	if ca.NotAfter.Before(notAfter) {
		notAfter = ca.NotAfter
	}
	template := &x509.Certificate{
		SerialNumber: serial, Subject: pkix.Name{CommonName: commonName}, URIs: []*url.URL{uri},
		NotBefore: now.Add(-5 * time.Minute), NotAfter: notAfter,
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{usage},
		BasicConstraintsValid: true,
	}
	der, err := x509.CreateCertificate(rand.Reader, template, ca, &key.PublicKey, caKey)
	if err != nil {
		return nil, nil, err
	}
	return encodeCertificateDER(der), encodePrivateKey(key), nil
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

func (m *Manager) rollWorkloads(ctx context.Context, annotations map[string]string) error {
	if err := m.rollAgents(ctx, annotations); err != nil {
		return err
	}
	return m.rollServer(ctx, annotations)
}

// advanceCARotation preserves connectivity across cached root pools. Old Agents
// trust only the old CA until they restart, so the Server must not receive a new
// client certificate first. Combined trust is published before this method.
func (m *Manager) advanceCARotation(ctx context.Context, annotations map[string]string) (bool, error) {
	if m.ServerName == "" && m.AgentName == "" {
		return true, nil
	}
	if m.AgentName != "" {
		agentsRolled, err := m.workloadPodsUseCertificates(ctx, m.AgentName, annotations)
		if err != nil {
			return false, err
		}
		if !agentsRolled {
			return false, m.rollAgents(ctx, annotations)
		}
	}
	if err := m.rollServer(ctx, annotations); err != nil {
		return false, err
	}
	return m.podsUseCertificates(ctx, annotations)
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

func (m *Manager) podsUseCertificates(ctx context.Context, annotations map[string]string) (bool, error) {
	if m.ServerName == "" && m.AgentName == "" {
		return true, nil
	}
	for _, name := range []string{m.ServerName, m.AgentName} {
		if name == "" {
			continue
		}
		rolled, err := m.workloadPodsUseCertificates(ctx, name, annotations)
		if err != nil || !rolled {
			return false, err
		}
	}
	return true, nil
}

func (m *Manager) workloadPodsUseCertificates(ctx context.Context, name string, annotations map[string]string) (bool, error) {
	pods, err := m.Client.CoreV1().Pods(m.Namespace).List(ctx, metav1.ListOptions{LabelSelector: "app.kubernetes.io/name=" + name})
	if err != nil {
		return false, err
	}
	if len(pods.Items) == 0 {
		return false, nil
	}
	for _, pod := range pods.Items {
		if pod.DeletionTimestamp != nil {
			continue
		}
		for key, value := range annotations {
			if pod.Annotations[key] != value {
				return false, nil
			}
		}
	}
	return true, nil
}

func caFingerprint(certificate *x509.Certificate) string {
	return dataFingerprint(certificate.Raw)
}

func dataFingerprint(data []byte) string {
	digest := sha256.Sum256(data)
	return hex.EncodeToString(digest[:])
}

func randomSerial() (*big.Int, error) {
	limit := new(big.Int).Lsh(big.NewInt(1), 128)
	return rand.Int(rand.Reader, limit)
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
