package observability

import (
	"io"
	"log/slog"
)

// AuditLogger emits only explicit, non-sensitive audit fields. Errors, request
// headers, bearer tokens, raw bytes, and protocol payloads are never arguments.
type AuditLogger struct {
	logger *slog.Logger
}

func NewAuditLogger(output io.Writer) *AuditLogger {
	if output == nil {
		output = io.Discard
	}
	return &AuditLogger{logger: slog.New(slog.NewJSONHandler(output, nil))}
}

func (a *AuditLogger) LoginFailure(identity, namespace string) {
	a.logger.Info("kubecap audit",
		"event", "login_failure", "identity", identity, "namespace", namespace)
}

func (a *AuditLogger) PolicyChange(identity, namespace, policy, operation string) {
	a.logger.Info("kubecap audit",
		"event", "policy_change", "identity", identity, "namespace", namespace,
		"policy", policy, "operation", operation)
}

func (a *AuditLogger) Export(identity, namespace, session string, missing uint64, truncated bool) {
	a.logger.Info("kubecap audit",
		"event", "export", "identity", identity, "namespace", namespace,
		"session", session, "missing_packets", missing, "truncated", truncated)
}
