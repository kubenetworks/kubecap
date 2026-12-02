package cli

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os/exec"
	"runtime"
	"strconv"
	"sync"
	"time"

	"github.com/spf13/cobra"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/labels"
	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/tools/portforward"
	"k8s.io/client-go/transport/spdy"
)

const portForwardStartupTimeout = 10 * time.Second

type localForward struct {
	forwarder *portforward.PortForwarder
	stop      chan struct{}
	done      chan struct{}
	closeOnce sync.Once
	mu        sync.Mutex
	runErr    error
}

func (f *localForward) Close() {
	f.closeOnce.Do(func() { close(f.stop) })
	select {
	case <-f.done:
	case <-time.After(10 * time.Second):
	}
}

func (f *localForward) Err() error {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.runErr
}

func (f *localForward) URL() (string, error) {
	ports, err := f.forwarder.GetPorts()
	if err != nil || len(ports) == 0 {
		return "", fmt.Errorf("port-forward did not allocate a local port: %w", err)
	}
	return "http://127.0.0.1:" + strconv.Itoa(int(ports[0].Local)), nil
}

func startServerPortForward(ctx context.Context, options *rootOptions, localPort int, namespaceOverride ...string) (*localForward, error) {
	config, err := options.configFlags.ToRESTConfig()
	if err != nil {
		return nil, fmt.Errorf("load kubeconfig: %w", err)
	}
	client, err := kubernetes.NewForConfig(config)
	if err != nil {
		return nil, fmt.Errorf("create Kubernetes client: %w", err)
	}
	namespace := options.platformNamespace
	if len(namespaceOverride) != 0 && namespaceOverride[0] != "" {
		namespace = namespaceOverride[0]
	}
	serviceName := options.release + "-server"
	service, err := client.CoreV1().Services(namespace).Get(ctx, serviceName, metav1.GetOptions{})
	if err != nil {
		return nil, fmt.Errorf("get Server Service: %w", err)
	}
	if len(service.Spec.Ports) == 0 {
		return nil, fmt.Errorf("Server Service has no ports")
	}
	pods, err := client.CoreV1().Pods(namespace).List(ctx, metav1.ListOptions{LabelSelector: labels.SelectorFromSet(service.Spec.Selector).String()})
	if err != nil {
		return nil, fmt.Errorf("list Server Pods: %w", err)
	}
	var selected *corev1.Pod
	for i := range pods.Items {
		pod := &pods.Items[i]
		if pod.Status.Phase != corev1.PodRunning || pod.DeletionTimestamp != nil {
			continue
		}
		for _, condition := range pod.Status.Conditions {
			if condition.Type == corev1.PodReady && condition.Status == corev1.ConditionTrue {
				selected = pod
				break
			}
		}
		if selected != nil {
			break
		}
	}
	if selected == nil {
		return nil, fmt.Errorf("no Ready Server Pod is available")
	}
	remotePort := service.Spec.Ports[0].TargetPort.IntValue()
	if remotePort == 0 {
		remotePort = int(service.Spec.Ports[0].Port)
	}

	transport, upgrader, err := spdy.RoundTripperFor(config)
	if err != nil {
		return nil, fmt.Errorf("create port-forward transport: %w", err)
	}
	request := client.CoreV1().RESTClient().Post().Resource("pods").Namespace(namespace).Name(selected.Name).SubResource("portforward")
	dialer := spdy.NewDialer(upgrader, &http.Client{Transport: transport}, http.MethodPost, request.URL())
	stop := make(chan struct{})
	ready := make(chan struct{})
	forwarder, err := portforward.NewOnAddresses(dialer, []string{"127.0.0.1"}, []string{fmt.Sprintf("%d:%d", localPort, remotePort)}, stop, ready, io.Discard, io.Discard)
	if err != nil {
		return nil, fmt.Errorf("create localhost port-forward: %w", err)
	}
	forward := &localForward{forwarder: forwarder, stop: stop, done: make(chan struct{})}
	go func() {
		err := forwarder.ForwardPorts()
		forward.mu.Lock()
		forward.runErr = err
		forward.mu.Unlock()
		close(forward.done)
	}()
	go func() {
		select {
		case <-ctx.Done():
			forward.Close()
		case <-forward.done:
		}
	}()
	select {
	case <-forwarder.Ready:
		return forward, nil
	case <-forward.done:
		return nil, fmt.Errorf("port-forward ended before readiness: %w", forward.Err())
	case <-time.After(portForwardStartupTimeout):
		forward.closeOnce.Do(func() { close(forward.stop) })
		return nil, fmt.Errorf("port-forward did not become ready within 10 seconds")
	case <-ctx.Done():
		forward.closeOnce.Do(func() { close(forward.stop) })
		return nil, ctx.Err()
	}
}

var openBrowser = func(ctx context.Context, target string) error {
	var command *exec.Cmd
	switch runtime.GOOS {
	case "darwin":
		command = exec.CommandContext(ctx, "open", target)
	case "windows":
		command = exec.CommandContext(ctx, "rundll32", "url.dll,FileProtocolHandler", target)
	default:
		command = exec.CommandContext(ctx, "xdg-open", target)
	}
	if err := command.Start(); err != nil {
		return err
	}
	go func() { _ = command.Wait() }()
	return nil
}

func newWebCommand(options *rootOptions) *cobra.Command {
	var localPort int
	command := &cobra.Command{
		Use: "web", Short: "Open the web UI through a localhost-only port-forward", Args: cobra.NoArgs,
		RunE: func(command *cobra.Command, _ []string) error {
			forward, err := startServerPortForward(command.Context(), options, localPort, options.platformNamespaceFor(command))
			if err != nil {
				return err
			}
			defer forward.Close()
			target, err := forward.URL()
			if err != nil {
				return err
			}
			fmt.Fprintf(command.OutOrStdout(), "KubeCAP web UI: %s\n", target)
			if err := openBrowser(command.Context(), target); err != nil {
				return fmt.Errorf("open browser for %s: %w", target, err)
			}
			select {
			case <-command.Context().Done():
				return nil
			case <-forward.done:
				if err := forward.Err(); err != nil {
					return fmt.Errorf("port-forward failed: %w", err)
				}
				return nil
			}
		},
	}
	command.Flags().IntVar(&localPort, "port", 0, "Local port on 127.0.0.1 (0 selects a free port)")
	return command
}

// Validate remote URLs centrally before handing them to policy clients.
func parseServerURL(raw string) (*url.URL, error) {
	parsed, err := url.Parse(raw)
	if err != nil || parsed.Host == "" || (parsed.Scheme != "http" && parsed.Scheme != "https") || parsed.User != nil {
		return nil, fmt.Errorf("server must be an http or https URL without user information")
	}
	return parsed, nil
}
