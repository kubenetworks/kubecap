package cli

import (
	"bytes"
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/spf13/cobra"
	apiextensionsv1 "k8s.io/apiextensions-apiserver/pkg/apis/apiextensions/v1"
	apiextensionsclient "k8s.io/apiextensions-apiserver/pkg/client/clientset/clientset"
	apiextensionsfake "k8s.io/apiextensions-apiserver/pkg/client/clientset/clientset/fake"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

func TestDeleteKubeCAPCRDsDeletesOnlyCaptureIntent(t *testing.T) {
	client := apiextensionsfake.NewSimpleClientset(
		&apiextensionsv1.CustomResourceDefinition{ObjectMeta: metav1.ObjectMeta{Name: "capturepolicies.kubecap.io"}},
		&apiextensionsv1.CustomResourceDefinition{ObjectMeta: metav1.ObjectMeta{Name: "capturesessions.kubecap.io"}},
		&apiextensionsv1.CustomResourceDefinition{ObjectMeta: metav1.ObjectMeta{Name: "clickhouses.example.io"}},
	)
	var _ apiextensionsclient.Interface = client
	if err := deleteKubeCAPCRDsWithClient(context.Background(), client); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"capturepolicies.kubecap.io", "capturesessions.kubecap.io"} {
		if _, err := client.ApiextensionsV1().CustomResourceDefinitions().Get(context.Background(), name, metav1.GetOptions{}); err == nil {
			t.Fatalf("KubeCAP CRD %s survived uninstall", name)
		}
	}
	if _, err := client.ApiextensionsV1().CustomResourceDefinitions().Get(context.Background(), "clickhouses.example.io", metav1.GetOptions{}); err != nil {
		t.Fatalf("unrelated CRD was deleted: %v", err)
	}
}

func TestUninstallDeletesCRDsOnlyAfterSuccessfulHelmRemoval(t *testing.T) {
	oldRun, oldDelete := runHelmUninstall, deleteKubeCAPCRDs
	defer func() { runHelmUninstall, deleteKubeCAPCRDs = oldRun, oldDelete }()
	calls := 0
	runHelmUninstall = func(_ *cobra.Command, _ *rootOptions, _ time.Duration) (string, error) {
		calls++
		return "kubecap", nil
	}
	deleteKubeCAPCRDs = func(context.Context, *rootOptions) error {
		calls++
		return nil
	}
	command := NewRootCommand("kubecap")
	var output bytes.Buffer
	command.SetOut(&output)
	command.SetErr(&output)
	command.SetArgs([]string{"uninstall", "--yes"})
	if err := command.Execute(); err != nil {
		t.Fatal(err)
	}
	if calls != 2 || !strings.Contains(output.String(), "KubeCAP CRDs") || !strings.Contains(output.String(), "ClickHouse PVC data was retained") {
		t.Fatalf("uninstall calls=%d output=%q", calls, output.String())
	}

	runHelmUninstall = func(_ *cobra.Command, _ *rootOptions, _ time.Duration) (string, error) {
		return "", errors.New("Helm uninstall failed")
	}
	deleteCalls := 0
	deleteKubeCAPCRDs = func(context.Context, *rootOptions) error {
		deleteCalls++
		return nil
	}
	failed := NewRootCommand("kubecap")
	failed.SetOut(&bytes.Buffer{})
	failed.SetErr(&bytes.Buffer{})
	failed.SetArgs([]string{"uninstall", "--yes"})
	if err := failed.Execute(); err == nil || deleteCalls != 0 {
		t.Fatalf("failed Helm uninstall err=%v deletedCRDs=%d", err, deleteCalls)
	}
}
