// Package cli implements both kubecap and the kubectl-cap plugin.
package cli

import (
	"fmt"
	"io"
	"io/fs"
	"strings"

	"github.com/kubenetworks/kubecap/charts"
	"github.com/spf13/cobra"
	"helm.sh/helm/v3/pkg/action"
	"helm.sh/helm/v3/pkg/chart"
	"helm.sh/helm/v3/pkg/chart/loader"
	"k8s.io/cli-runtime/pkg/genericclioptions"
)

type rootOptions struct {
	configFlags       *genericclioptions.ConfigFlags
	release           string
	platformNamespace string
}

// NewRootCommand constructs either binary's root; all commands share Kubernetes
// client flags and the same embedded chart.
func NewRootCommand(use string) *cobra.Command {
	namespace := "kubecap-system"
	options := &rootOptions{configFlags: genericclioptions.NewConfigFlags(true), platformNamespace: namespace}
	options.configFlags.Namespace = &namespace
	root := &cobra.Command{
		Use: use, Short: "Operate the KubeCAP capture platform",
		SilenceUsage: true, SilenceErrors: true,
	}
	options.configFlags.AddFlags(root.PersistentFlags())
	root.PersistentFlags().StringVar(&options.release, "release", "kubecap", "Helm release name")
	root.PersistentFlags().StringVar(&options.platformNamespace, "platform-namespace", namespace, "Namespace of the KubeCAP release and port-forward Service")
	root.AddCommand(newInstallCommand(options), newStatusCommand(options), newUninstallCommand(options), newWebCommand(options), newPolicyCommand(options))
	return root
}

func (o *rootOptions) platformNamespaceFor(command *cobra.Command) string {
	if command.Flags().Changed("platform-namespace") {
		return o.platformNamespace
	}
	// Preserve the original platform-only commands' --namespace behavior.
	// Policy commands never call this helper and always use platformNamespace.
	if command.Flags().Changed("namespace") {
		return *o.configFlags.Namespace
	}
	return o.platformNamespace
}

func (o *rootOptions) helmConfiguration(command *cobra.Command) (*action.Configuration, error) {
	configuration := new(action.Configuration)
	if err := configuration.Init(o.configFlags, o.platformNamespaceFor(command), "", func(format string, args ...any) {
		fmt.Fprintf(command.ErrOrStderr(), format+"\n", args...)
	}); err != nil {
		return nil, fmt.Errorf("initialize Kubernetes client: %w", err)
	}
	return configuration, nil
}

func embeddedChart() (*chart.Chart, error) {
	var files []*loader.BufferedFile
	err := fs.WalkDir(charts.Files, "kubecap", func(path string, entry fs.DirEntry, err error) error {
		if err != nil || entry.IsDir() {
			return err
		}
		data, err := fs.ReadFile(charts.Files, path)
		if err != nil {
			return err
		}
		name := strings.TrimPrefix(path, "kubecap/")
		files = append(files, &loader.BufferedFile{Name: name, Data: data})
		return nil
	})
	if err != nil {
		return nil, fmt.Errorf("read embedded Helm chart: %w", err)
	}
	loaded, err := loader.LoadFiles(files)
	if err != nil {
		return nil, fmt.Errorf("load embedded Helm chart: %w", err)
	}
	return loaded, nil
}

func printInstallWarnings(output io.Writer, values map[string]any) {
	agent, _ := values["agent"].(map[string]any)
	if privileged, _ := agent["privileged"].(bool); privileged {
		fmt.Fprintln(output, "WARNING: Agent privileged mode is enabled; prefer the explicit default capabilities.")
	}
	clickhouse, _ := values["clickhouse"].(map[string]any)
	embedded, _ := clickhouse["embedded"].(map[string]any)
	if enabled, _ := embedded["enabled"].(bool); enabled {
		fmt.Fprintln(output, "WARNING: Embedded ClickHouse is single-replica and not highly available; use it only for evaluation. Its PVC data survives uninstall.")
	}
}
