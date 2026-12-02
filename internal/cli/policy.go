package cli

import (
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
	"strings"
	"time"

	kubecapv1 "github.com/kubenetworks/kubecap/api/kubecap/v1alpha1"
	"github.com/spf13/cobra"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"sigs.k8s.io/yaml"
)

const (
	policyRequestTimeout = 10 * time.Second
	maxPolicyResponse    = 2 << 20
)

type policyOptions struct {
	tokenFile string
	server    string
}

type policyClient struct {
	base                  *url.URL
	client                *http.Client
	csrf                  string
	secureLoopbackCookies []*http.Cookie
}

type policyResponse struct {
	status  int
	body    []byte
	cookies []*http.Cookie
}

func readToken(path, environment string) (string, error) {
	if path != "" {
		data, err := os.ReadFile(path)
		if err != nil {
			return "", fmt.Errorf("read token file: %w", err)
		}
		environment = string(data)
	}
	token := strings.TrimSpace(environment)
	if token == "" {
		return "", fmt.Errorf("Kubernetes token is required via --token-file or KUBECAP_TOKEN")
	}
	return token, nil
}

func newPolicyCommand(options *rootOptions) *cobra.Command {
	policyFlags := &policyOptions{}
	command := &cobra.Command{Use: "policy", Short: "Manage CapturePolicies through the authenticated Server API"}
	command.PersistentFlags().StringVar(&policyFlags.tokenFile, "token-file", "", "File containing a Kubernetes bearer token")
	command.PersistentFlags().StringVar(&policyFlags.server, "server", "", "Reachable Server URL; otherwise use temporary localhost port-forward")
	command.AddCommand(
		newPolicyListCommand(options, policyFlags),
		newPolicyApplyCommand(options, policyFlags),
		newPolicyDeleteCommand(options, policyFlags),
	)
	return command
}

func newPolicyListCommand(options *rootOptions, policyFlags *policyOptions) *cobra.Command {
	return &cobra.Command{
		Use: "list", Short: "List CapturePolicies in a namespace", Args: cobra.NoArgs,
		RunE: func(command *cobra.Command, _ []string) error {
			return runPolicy(command, options, policyFlags, func(ctx context.Context, client *policyClient) error {
				response, err := client.request(ctx, http.MethodGet, "/api/v1/policies", *options.configFlags.Namespace, nil)
				if err != nil {
					return err
				}
				if response.status != http.StatusOK {
					return policyStatusError(response)
				}
				var output bytes.Buffer
				if err := json.Indent(&output, response.body, "", "  "); err != nil {
					return fmt.Errorf("decode policy response: %w", err)
				}
				fmt.Fprintln(command.OutOrStdout(), output.String())
				return nil
			})
		},
	}
}

type policyDocument struct {
	metav1.TypeMeta `json:",inline"`
	Metadata        metav1.ObjectMeta           `json:"metadata"`
	Spec            kubecapv1.CapturePolicySpec `json:"spec"`
}

func newPolicyApplyCommand(options *rootOptions, policyFlags *policyOptions) *cobra.Command {
	var filename string
	command := &cobra.Command{
		Use: "apply", Short: "Create or replace a CapturePolicy from YAML or JSON", Args: cobra.NoArgs,
		RunE: func(command *cobra.Command, _ []string) error {
			data, err := os.ReadFile(filename)
			if err != nil {
				return fmt.Errorf("read policy file: %w", err)
			}
			jsonData, err := yaml.YAMLToJSON(data)
			if err != nil {
				return fmt.Errorf("parse policy YAML: %w", err)
			}
			var policy policyDocument
			if err := yaml.UnmarshalStrict(jsonData, &policy); err != nil {
				return fmt.Errorf("invalid CapturePolicy: %w", err)
			}
			if policy.APIVersion != kubecapv1.SchemeGroupVersion.String() || policy.Kind != "CapturePolicy" {
				return fmt.Errorf("policy file must be %s kind CapturePolicy", kubecapv1.SchemeGroupVersion.String())
			}
			namespace := ""
			if command.Flags().Changed("namespace") {
				namespace = *options.configFlags.Namespace
			}
			if namespace != "" {
				if policy.Metadata.Namespace != "" && policy.Metadata.Namespace != namespace {
					return fmt.Errorf("policy namespace and --namespace differ")
				}
				policy.Metadata.Namespace = namespace
			}
			if policy.Metadata.Name == "" || policy.Metadata.Namespace == "" {
				return fmt.Errorf("CapturePolicy metadata.name and metadata.namespace are required")
			}
			body, err := json.Marshal(struct {
				Metadata metav1.ObjectMeta           `json:"metadata"`
				Spec     kubecapv1.CapturePolicySpec `json:"spec"`
			}{Metadata: policy.Metadata, Spec: policy.Spec})
			if err != nil {
				return err
			}
			return runPolicy(command, options, policyFlags, func(ctx context.Context, client *policyClient) error {
				response, err := client.request(ctx, http.MethodPost, "/api/v1/policies", policy.Metadata.Namespace, body)
				if err != nil {
					return err
				}
				if response.status == http.StatusConflict {
					response, err = client.request(ctx, http.MethodPut, "/api/v1/policies/"+url.PathEscape(policy.Metadata.Name), policy.Metadata.Namespace, body)
					if err != nil {
						return err
					}
				}
				if response.status != http.StatusCreated && response.status != http.StatusOK {
					return policyStatusError(response)
				}
				fmt.Fprintf(command.OutOrStdout(), "CapturePolicy %s/%s applied\n", policy.Metadata.Namespace, policy.Metadata.Name)
				return nil
			})
		},
	}
	command.Flags().StringVarP(&filename, "filename", "f", "", "CapturePolicy YAML or JSON file")
	_ = command.MarkFlagRequired("filename")
	return command
}

func newPolicyDeleteCommand(options *rootOptions, policyFlags *policyOptions) *cobra.Command {
	return &cobra.Command{
		Use: "delete NAME", Short: "Delete a CapturePolicy", Args: cobra.ExactArgs(1),
		RunE: func(command *cobra.Command, args []string) error {
			namespace := *options.configFlags.Namespace
			return runPolicy(command, options, policyFlags, func(ctx context.Context, client *policyClient) error {
				response, err := client.request(ctx, http.MethodDelete, "/api/v1/policies/"+url.PathEscape(args[0]), namespace, nil)
				if err != nil {
					return err
				}
				if response.status != http.StatusNoContent {
					return policyStatusError(response)
				}
				fmt.Fprintf(command.OutOrStdout(), "CapturePolicy %s/%s deleted\n", namespace, args[0])
				return nil
			})
		},
	}
}

func runPolicy(command *cobra.Command, options *rootOptions, flags *policyOptions, operation func(context.Context, *policyClient) error) error {
	token, err := readToken(flags.tokenFile, os.Getenv("KUBECAP_TOKEN"))
	if err != nil {
		return err
	}
	target := flags.server
	var forward *localForward
	if target == "" {
		forward, err = startServerPortForward(command.Context(), options, 0)
		if err != nil {
			return redactToken(err, token)
		}
		defer forward.Close()
		target, err = forward.URL()
		if err != nil {
			return err
		}
	}
	base, err := parseServerURL(target)
	if err != nil {
		return err
	}
	jar, err := cookiejar.New(nil)
	if err != nil {
		return err
	}
	transport := http.DefaultTransport.(*http.Transport).Clone()
	if options.configFlags.CAFile != nil && *options.configFlags.CAFile != "" {
		caData, err := os.ReadFile(*options.configFlags.CAFile)
		if err != nil {
			return fmt.Errorf("read Server certificate authority: %w", err)
		}
		roots, err := x509.SystemCertPool()
		if err != nil || roots == nil {
			roots = x509.NewCertPool()
		}
		if !roots.AppendCertsFromPEM(caData) {
			return fmt.Errorf("Server certificate authority contains no certificates")
		}
		transport.TLSClientConfig = &tls.Config{MinVersion: tls.VersionTLS12, RootCAs: roots}
	}
	client := &policyClient{base: base, client: &http.Client{Timeout: policyRequestTimeout, Jar: jar, Transport: transport}}
	if err := client.login(command.Context(), token); err != nil {
		return redactToken(err, token)
	}
	defer func() {
		ctx, cancel := context.WithTimeout(context.Background(), policyRequestTimeout)
		defer cancel()
		_, _ = client.request(ctx, http.MethodPost, "/api/v1/logout", "", nil)
	}()
	if err := operation(command.Context(), client); err != nil {
		return redactToken(err, token)
	}
	return nil
}

func (c *policyClient) login(ctx context.Context, token string) error {
	body, _ := json.Marshal(map[string]string{"token": token})
	response, err := c.request(ctx, http.MethodPost, "/api/v1/auth/token", "", body)
	if err != nil {
		return err
	}
	if response.status != http.StatusOK {
		return policyStatusError(response)
	}
	var result struct {
		CSRF string `json:"csrfToken"`
	}
	if err := json.Unmarshal(response.body, &result); err != nil || result.CSRF == "" {
		return fmt.Errorf("Server login response did not contain a CSRF token")
	}
	c.csrf = result.CSRF
	if c.base.Scheme == "http" && isNumericLoopback(c.base.Hostname()) {
		for _, cookie := range response.cookies {
			if cookie.Secure && (cookie.Name == "kubecap_session" || cookie.Name == "kubecap_csrf") {
				c.secureLoopbackCookies = append(c.secureLoopbackCookies, cookie)
			}
		}
	}
	return nil
}

func (c *policyClient) request(ctx context.Context, method, path, namespace string, body []byte) (policyResponse, error) {
	endpoint := c.base.ResolveReference(&url.URL{Path: path})
	if namespace != "" {
		query := endpoint.Query()
		query.Set("namespace", namespace)
		endpoint.RawQuery = query.Encode()
	}
	request, err := http.NewRequestWithContext(ctx, method, endpoint.String(), bytes.NewReader(body))
	if err != nil {
		return policyResponse{}, err
	}
	if body != nil {
		request.Header.Set("Content-Type", "application/json")
	}
	if method != http.MethodGet {
		request.Header.Set("Origin", c.base.Scheme+"://"+c.base.Host)
		if path != "/api/v1/auth/token" {
			request.Header.Set("X-CSRF-Token", c.csrf)
		}
	}
	if len(c.secureLoopbackCookies) != 0 {
		jarCookies := map[string]bool{}
		if c.client.Jar != nil {
			for _, cookie := range c.client.Jar.Cookies(endpoint) {
				jarCookies[cookie.Name] = true
			}
		}
		for _, cookie := range c.secureLoopbackCookies {
			if !jarCookies[cookie.Name] {
				request.AddCookie(cookie)
			}
		}
	}
	response, err := c.client.Do(request)
	if err != nil {
		return policyResponse{}, fmt.Errorf("Server request failed: %w", err)
	}
	defer response.Body.Close()
	data, err := io.ReadAll(io.LimitReader(response.Body, maxPolicyResponse+1))
	if err != nil {
		return policyResponse{}, err
	}
	if len(data) > maxPolicyResponse {
		return policyResponse{}, fmt.Errorf("Server response exceeds 2MiB")
	}
	return policyResponse{status: response.StatusCode, body: data, cookies: response.Cookies()}, nil
}

func isNumericLoopback(host string) bool {
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

func policyStatusError(response policyResponse) error {
	var payload struct {
		Error struct {
			Message string `json:"message"`
		} `json:"error"`
	}
	if json.Unmarshal(response.body, &payload) == nil && payload.Error.Message != "" {
		return fmt.Errorf("Server returned HTTP %d: %s", response.status, payload.Error.Message)
	}
	return fmt.Errorf("Server returned HTTP %d", response.status)
}

func redactToken(err error, token string) error {
	if err == nil || token == "" {
		return err
	}
	return fmt.Errorf("%s", strings.ReplaceAll(err.Error(), token, "[REDACTED]"))
}
