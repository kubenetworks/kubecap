package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"log"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	kubecapv1 "github.com/kubenetworks/kubecap/api/kubecap/v1alpha1"
	"github.com/kubenetworks/kubecap/internal/auth"
	"github.com/kubenetworks/kubecap/internal/buildinfo"
	"github.com/kubenetworks/kubecap/internal/controller"
	"github.com/kubenetworks/kubecap/internal/ingest"
	"github.com/kubenetworks/kubecap/internal/observability"
	"github.com/kubenetworks/kubecap/internal/platformtls"
	"github.com/kubenetworks/kubecap/internal/serverapi"
	"github.com/kubenetworks/kubecap/internal/storage/clickhouse"
	"github.com/prometheus/client_golang/prometheus"
	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/resource"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/client-go/kubernetes"
	ctrl "sigs.k8s.io/controller-runtime"
	metricsserver "sigs.k8s.io/controller-runtime/pkg/metrics/server"
)

const cleanupTimeout = 10 * time.Second

func main() {
	listen := flag.String("listen", ":8080", "HTTP application listen address")
	flag.Parse()
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if err := run(ctx, *listen); err != nil {
		log.Printf("kubecap-server: %v", err)
		os.Exit(1)
	}
}

func run(parent context.Context, listen string) (result error) {
	ctx, cancel := context.WithCancel(parent)
	defer cancel()
	config, err := ctrl.GetConfig()
	if err != nil {
		return fmt.Errorf("load Kubernetes configuration: %w", err)
	}
	clientset, err := kubernetes.NewForConfig(config)
	if err != nil {
		return fmt.Errorf("create Kubernetes client: %w", err)
	}
	namespace := os.Getenv("POD_NAMESPACE")
	if namespace == "" {
		return fmt.Errorf("POD_NAMESPACE is required")
	}
	secretName := environmentDefault("TLS_SECRET", "kubecap-mtls")
	tlsManager := &platformtls.Manager{
		Client: clientset, Namespace: namespace, SecretName: secretName,
		ServerName: environmentDefault("SERVER_NAME", "kubecap-server"), AgentName: environmentDefault("AGENT_NAME", "kubecap-agent"),
	}
	ensureCtx, ensureCancel := context.WithTimeout(ctx, cleanupTimeout)
	err = tlsManager.Ensure(ensureCtx)
	ensureCancel()
	if err != nil {
		return fmt.Errorf("ensure platform mTLS: %w", err)
	}
	tlsDir := environmentDefault("TLS_DIR", "/etc/kubecap/tls")
	if err := waitForCertificates(ctx, tlsDir); err != nil {
		return err
	}

	storeConfig, err := clickHouseConfig()
	if err != nil {
		return err
	}
	store, err := clickhouse.Open(storeConfig)
	if err != nil {
		return err
	}
	storeOwned := true
	defer func() {
		if storeOwned {
			result = errors.Join(result, closeStoreWithin(store, cleanupTimeout))
		}
	}()
	metadataTTL, err := time.ParseDuration(environmentDefault("CLICKHOUSE_METADATA_TTL", "168h"))
	if err != nil {
		return fmt.Errorf("CLICKHOUSE_METADATA_TTL: %w", err)
	}
	rawTTL, err := time.ParseDuration(environmentDefault("CLICKHOUSE_RAW_TTL", "24h"))
	if err != nil {
		return fmt.Errorf("CLICKHOUSE_RAW_TTL: %w", err)
	}
	migrateCtx, migrateCancel := context.WithTimeout(ctx, 30*time.Second)
	err = store.Migrate(migrateCtx, metadataTTL, rawTTL)
	migrateCancel()
	if err != nil {
		return err
	}

	scheme := runtime.NewScheme()
	for _, add := range []func(*runtime.Scheme) error{corev1.AddToScheme, appsv1.AddToScheme, kubecapv1.AddToScheme} {
		if err := add(scheme); err != nil {
			return err
		}
	}
	manager, err := ctrl.NewManager(config, ctrl.Options{
		Scheme: scheme, Metrics: metricsserver.Options{BindAddress: "0"}, HealthProbeBindAddress: "0",
		GracefulShutdownTimeout: durationPointer(cleanupTimeout),
	})
	if err != nil {
		return fmt.Errorf("create controller manager: %w", err)
	}
	registry := prometheus.NewRegistry()
	metrics := observability.NewMetrics(registry)
	if err := clickhouse.RegisterMetrics(registry); err != nil {
		return fmt.Errorf("register ClickHouse metrics: %w", err)
	}
	hub := ingest.NewHub(10000)
	queueSize, err := environmentInt("INGEST_QUEUE_SIZE", 10000)
	if err != nil {
		return err
	}
	batchSize, err := environmentInt("CLICKHOUSE_BATCH_SIZE", 5000)
	if err != nil {
		return err
	}
	batchInterval, err := time.ParseDuration(environmentDefault("CLICKHOUSE_BATCH_INTERVAL", "500ms"))
	if err != nil {
		return fmt.Errorf("CLICKHOUSE_BATCH_INTERVAL: %w", err)
	}
	ingester := ingest.NewIngester(store, hub, ingest.Config{QueueSize: queueSize, BatchSize: batchSize, BatchInterval: batchInterval, Metrics: metrics})
	agentPort, err := environmentInt("AGENT_PORT", controller.DefaultAgentPort)
	if err != nil {
		return err
	}
	agentClient, err := controller.NewAgentClient(controller.AgentClientConfig{
		CAPath: filepath.Join(tlsDir, "ca.crt"), CertPath: filepath.Join(tlsDir, "client.crt"), KeyPath: filepath.Join(tlsDir, "client.key"),
		Port: agentPort, Metrics: metrics, Version: buildinfo.VersionFromEnvironment(),
	})
	if err != nil {
		return err
	}
	if err := (&controller.PolicyReconciler{Client: manager.GetClient(), Scheme: scheme}).SetupWithManager(manager); err != nil {
		return err
	}
	if err := (&controller.SessionReconciler{
		Client: manager.GetClient(), Agent: agentClient, Ingester: ingester, AgentNamespace: environmentDefault("AGENT_NAMESPACE", namespace),
	}).SetupWithManager(manager); err != nil {
		return err
	}
	liveQueueSize, err := environmentInt("LIVE_QUEUE_SIZE", 256)
	if err != nil {
		return err
	}
	secureCookies, err := environmentBool("SECURE_COOKIES", false)
	if err != nil {
		return err
	}
	loginPerPeer, err := environmentInt("LOGIN_PER_PEER_PER_MINUTE", 10)
	if err != nil {
		return err
	}
	loginGlobal, err := environmentInt("LOGIN_GLOBAL_PER_MINUTE", 100)
	if err != nil {
		return err
	}
	exportLimits, err := exportSettingsFromEnvironment()
	if err != nil {
		return err
	}
	application := &http.Server{
		Addr: listen, ReadHeaderTimeout: 5 * time.Second, IdleTimeout: 90 * time.Second,
		Handler: serverapi.NewRouter(serverapi.Dependencies{
			Authenticator: auth.NewAuthenticator(clientset.AuthenticationV1().TokenReviews(), auth.NewSessionStore(8*time.Hour)),
			Authorizer:    auth.NewAuthorizer(clientset.AuthorizationV1().SubjectAccessReviews()),
			Store:         store, Hub: hub, Kubernetes: manager.GetClient(), Metrics: metrics,
			Audit: observability.NewAuditLogger(os.Stderr), AllowedOrigins: splitEnvironment("ALLOWED_ORIGINS"),
			SecureCookies: secureCookies, LiveQueueSize: liveQueueSize,
			LoginPerPeer: loginPerPeer, LoginGlobal: loginGlobal,
			ExportConcurrency: exportLimits.concurrency, ExportSpoolBytes: exportLimits.spoolBytes,
			ExportTotalSpoolBytes: exportLimits.totalBytes, ExportTempDir: exportLimits.tempDir,
		}),
	}
	adminPort, err := environmentInt("ADMIN_PORT", 9090)
	if err != nil {
		return err
	}
	admin, err := observability.NewAdminServer(os.Getenv("POD_IP"), adminPort, registry)
	if err != nil {
		return fmt.Errorf("create admin metrics listener: %w", err)
	}

	errCh := make(chan error, 3)
	var workers sync.WaitGroup
	workers.Add(3)
	go func() { defer workers.Done(); errCh <- normalizeHTTPError(application.ListenAndServe()) }()
	go func() { defer workers.Done(); errCh <- normalizeHTTPError(admin.ListenAndServe()) }()
	go func() { defer workers.Done(); errCh <- manager.Start(ctx) }()
	go runCertificateRefreshes(ctx, tlsManager)

	var runErr error
	select {
	case <-parent.Done():
	case runErr = <-errCh:
	}
	cancel()
	storeOwned = false
	shutdownErr := shutdownServer(application, admin, &workers, store, cleanupTimeout)
	if runErr != nil && !errors.Is(runErr, context.Canceled) {
		return errors.Join(runErr, shutdownErr)
	}
	return shutdownErr
}

func runCertificateRefreshes(ctx context.Context, manager *platformtls.Manager) {
	ticker := time.NewTicker(time.Hour)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			ensureCtx, cancel := context.WithTimeout(ctx, cleanupTimeout)
			if err := manager.Ensure(ensureCtx); err != nil && ctx.Err() == nil {
				log.Printf("platform certificate refresh failed: %v", err)
			}
			cancel()
		}
	}
}

func waitForCertificates(ctx context.Context, directory string) error {
	ctx, cancel := context.WithTimeout(ctx, cleanupTimeout)
	defer cancel()
	for {
		complete := true
		for _, name := range []string{"ca.crt", "client.crt", "client.key"} {
			if info, err := os.Stat(filepath.Join(directory, name)); err != nil || info.Size() == 0 {
				complete = false
			}
		}
		if complete {
			return nil
		}
		select {
		case <-ctx.Done():
			return fmt.Errorf("platform certificates were not mounted within 10 seconds")
		case <-time.After(100 * time.Millisecond):
		}
	}
}

func clickHouseConfig() (clickhouse.Config, error) {
	config := clickhouse.Config{Database: environmentDefault("CLICKHOUSE_DATABASE", "kubecap"), Username: os.Getenv("CLICKHOUSE_USERNAME"), Password: os.Getenv("CLICKHOUSE_PASSWORD")}
	dsn := os.Getenv("CLICKHOUSE_DSN")
	if dsn != "" {
		parsed, err := url.Parse(dsn)
		if err != nil || parsed.Scheme != "tcp" || parsed.Host == "" {
			return config, fmt.Errorf("CLICKHOUSE_DSN must be a tcp://host:port URL")
		}
		config.Address = parsed.Host
		if database := strings.Trim(parsed.Path, "/"); database != "" {
			config.Database = database
		}
		if parsed.User != nil {
			if config.Username == "" {
				config.Username = parsed.User.Username()
			}
			if password, ok := parsed.User.Password(); ok && config.Password == "" {
				config.Password = password
			}
		}
	} else {
		config.Address = os.Getenv("CLICKHOUSE_ADDRESS")
	}
	if config.Address == "" {
		return config, fmt.Errorf("CLICKHOUSE_DSN or CLICKHOUSE_ADDRESS is required")
	}
	return config, nil
}

func environmentDefault(name, fallback string) string {
	if value := os.Getenv(name); value != "" {
		return value
	}
	return fallback
}

type exportSettings struct {
	concurrency int
	spoolBytes  int64
	totalBytes  int64
	tempDir     string
}

func exportSettingsFromEnvironment() (exportSettings, error) {
	settings := exportSettings{tempDir: strings.TrimSpace(os.Getenv("EXPORT_TEMP_DIR"))}
	var err error
	if settings.concurrency, err = environmentInt("EXPORT_CONCURRENCY", 2); err != nil {
		return settings, err
	}
	if settings.spoolBytes, err = environmentByteQuantity("EXPORT_SPOOL_LIMIT", "1Gi"); err != nil {
		return settings, err
	}
	if settings.totalBytes, err = environmentByteQuantity("EXPORT_TOTAL_SPOOL_LIMIT", "2Gi"); err != nil {
		return settings, err
	}
	if settings.totalBytes < settings.spoolBytes {
		return settings, fmt.Errorf("EXPORT_TOTAL_SPOOL_LIMIT must be at least EXPORT_SPOOL_LIMIT")
	}
	return settings, nil
}

func environmentByteQuantity(name, fallback string) (int64, error) {
	value := environmentDefault(name, fallback)
	quantity, err := resource.ParseQuantity(value)
	if err != nil {
		return 0, fmt.Errorf("%s: %w", name, err)
	}
	bytes, exact := quantity.AsInt64()
	if !exact || bytes <= 0 {
		return 0, fmt.Errorf("%s must be a positive whole-byte quantity", name)
	}
	return bytes, nil
}

func environmentInt(name string, fallback int) (int, error) {
	value := os.Getenv(name)
	if value == "" {
		return fallback, nil
	}
	parsed, err := strconv.Atoi(value)
	if err != nil || parsed <= 0 {
		return 0, fmt.Errorf("%s must be a positive integer", name)
	}
	return parsed, nil
}

func environmentBool(name string, fallback bool) (bool, error) {
	value := os.Getenv(name)
	if value == "" {
		return fallback, nil
	}
	parsed, err := strconv.ParseBool(value)
	if err != nil {
		return false, fmt.Errorf("%s must be a boolean", name)
	}
	return parsed, nil
}

func splitEnvironment(name string) []string {
	var result []string
	for value := range strings.SplitSeq(os.Getenv(name), ",") {
		if value = strings.TrimSpace(value); value != "" {
			result = append(result, value)
		}
	}
	return result
}

func normalizeHTTPError(err error) error {
	if errors.Is(err, http.ErrServerClosed) {
		return nil
	}
	return err
}

func durationPointer(duration time.Duration) *time.Duration { return &duration }
