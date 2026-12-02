package cli

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/spf13/cobra"
	"helm.sh/helm/v3/pkg/action"
	"helm.sh/helm/v3/pkg/cli/values"
	"helm.sh/helm/v3/pkg/storage/driver"
	apiextensionsclient "k8s.io/apiextensions-apiserver/pkg/client/clientset/clientset"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

func newInstallCommand(options *rootOptions) *cobra.Command {
	var setValues []string
	var wait bool
	var timeout time.Duration
	command := &cobra.Command{
		Use: "install", Short: "Install or upgrade the embedded KubeCAP Helm chart",
		RunE: func(command *cobra.Command, _ []string) error {
			merged, err := (&values.Options{Values: setValues}).MergeValues(nil)
			if err != nil {
				return fmt.Errorf("parse Helm values: %w", err)
			}
			printInstallWarnings(command.OutOrStdout(), merged)
			configuration, err := options.helmConfiguration(command)
			if err != nil {
				return err
			}
			embedded, err := embeddedChart()
			if err != nil {
				return err
			}
			get := action.NewGet(configuration)
			_, getErr := get.Run(options.release)
			if getErr == nil {
				upgrade := action.NewUpgrade(configuration)
				upgrade.Namespace = options.platformNamespaceFor(command)
				upgrade.Wait = wait
				upgrade.Timeout = timeout
				release, err := upgrade.RunWithContext(command.Context(), options.release, embedded, merged)
				if err != nil {
					return fmt.Errorf("upgrade release %s: %w", options.release, err)
				}
				fmt.Fprintf(command.OutOrStdout(), "KubeCAP release %s is %s in namespace %s\n", release.Name, release.Info.Status, release.Namespace)
				return nil
			}
			if !errors.Is(getErr, driver.ErrReleaseNotFound) {
				return fmt.Errorf("inspect release %s: %w", options.release, getErr)
			}
			install := action.NewInstall(configuration)
			install.ReleaseName = options.release
			install.Namespace = options.platformNamespaceFor(command)
			install.CreateNamespace = true
			install.Wait = wait
			install.Timeout = timeout
			release, err := install.RunWithContext(command.Context(), embedded, merged)
			if err != nil {
				return fmt.Errorf("install release %s: %w", options.release, err)
			}
			fmt.Fprintf(command.OutOrStdout(), "KubeCAP release %s is %s in namespace %s\n", release.Name, release.Info.Status, release.Namespace)
			return nil
		},
	}
	command.Flags().StringArrayVar(&setValues, "set", nil, "Set a Helm value (repeatable)")
	command.Flags().BoolVar(&wait, "wait", true, "Wait for workloads to become ready")
	command.Flags().DurationVar(&timeout, "timeout", 5*time.Minute, "Helm operation timeout")
	return command
}

func newStatusCommand(options *rootOptions) *cobra.Command {
	return &cobra.Command{
		Use: "status", Short: "Show embedded Helm release status", Args: cobra.NoArgs,
		RunE: func(command *cobra.Command, _ []string) error {
			configuration, err := options.helmConfiguration(command)
			if err != nil {
				return err
			}
			status := action.NewStatus(configuration)
			release, err := status.Run(options.release)
			if err != nil {
				return fmt.Errorf("get release status: %w", err)
			}
			fmt.Fprintf(command.OutOrStdout(), "NAME: %s\nNAMESPACE: %s\nSTATUS: %s\nREVISION: %d\nCHART: %s-%s\n", release.Name, release.Namespace, release.Info.Status, release.Version, release.Chart.Name(), release.Chart.Metadata.Version)
			return nil
		},
	}
}

var runHelmUninstall = func(command *cobra.Command, options *rootOptions, timeout time.Duration) (string, error) {
	configuration, err := options.helmConfiguration(command)
	if err != nil {
		return "", err
	}
	uninstall := action.NewUninstall(configuration)
	uninstall.Wait = true
	uninstall.Timeout = timeout
	response, err := uninstall.Run(options.release)
	if err != nil {
		return "", fmt.Errorf("uninstall release %s: %w", options.release, err)
	}
	if response == nil || response.Release == nil {
		return "", fmt.Errorf("uninstall release %s returned no release", options.release)
	}
	return response.Release.Name, nil
}

var deleteKubeCAPCRDs = func(ctx context.Context, options *rootOptions) error {
	config, err := options.configFlags.ToRESTConfig()
	if err != nil {
		return fmt.Errorf("load Kubernetes config for CRD cleanup: %w", err)
	}
	client, err := apiextensionsclient.NewForConfig(config)
	if err != nil {
		return fmt.Errorf("create CRD cleanup client: %w", err)
	}
	return deleteKubeCAPCRDsWithClient(ctx, client)
}

func deleteKubeCAPCRDsWithClient(ctx context.Context, client apiextensionsclient.Interface) error {
	for _, name := range []string{"capturepolicies.kubecap.io", "capturesessions.kubecap.io"} {
		if err := client.ApiextensionsV1().CustomResourceDefinitions().Delete(ctx, name, metav1.DeleteOptions{}); err != nil && !apierrors.IsNotFound(err) {
			return fmt.Errorf("delete KubeCAP CRD %s: %w", name, err)
		}
	}
	return nil
}

func newUninstallCommand(options *rootOptions) *cobra.Command {
	var yes bool
	var timeout time.Duration
	command := &cobra.Command{
		Use: "uninstall", Short: "Uninstall KubeCAP and its CRDs while retaining ClickHouse data", Args: cobra.NoArgs,
		RunE: func(command *cobra.Command, _ []string) error {
			if !yes {
				return fmt.Errorf("uninstall requires --yes; KubeCAP CRDs and capture intent are deleted, while ClickHouse data is retained")
			}
			releaseName, err := runHelmUninstall(command, options, timeout)
			if err != nil {
				return err
			}
			if err := deleteKubeCAPCRDs(command.Context(), options); err != nil {
				return fmt.Errorf("release %s was uninstalled but KubeCAP CRD cleanup failed: %w", releaseName, err)
			}
			fmt.Fprintf(command.OutOrStdout(), "Uninstalled %s. KubeCAP CRDs and capture intent were deleted; ClickHouse PVC data was retained.\n", releaseName)
			return nil
		},
	}
	command.Flags().BoolVar(&yes, "yes", false, "Confirm uninstall")
	command.Flags().DurationVar(&timeout, "timeout", 5*time.Minute, "Helm operation timeout")
	return command
}
