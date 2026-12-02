#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../../.." && pwd)"
CHART="$ROOT/charts/kubecap"
TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT

helm template kubecap "$CHART" --namespace kubecap-system \
  --set clickhouse.dsn=tcp://clickhouse.database.svc:9000 \
  --set ingress.enabled=true --set ingress.host=kubecap.example.com >"$TMP/external.yaml"
helm template kubecap "$CHART" --namespace kubecap-system \
  --set clickhouse.embedded.enabled=true --set agent.privileged=true >"$TMP/embedded.yaml"
helm template kubecap "$CHART" --namespace kubecap-system \
  --set clickhouse.dsn=tcp://clickhouse.database.svc:19000 \
  --set server.service.port=18080 --set server.adminPort=19090 --set agent.port=19443 \
  --set releaseVersion=2.0.0 --set server.image.tag=cached-old --set agent.image.tag=independent-new \
  --set server.exports.concurrency=3 --set server.exports.spoolLimit=512Mi \
  --set server.exports.totalSpoolLimit=1Gi --set server.exports.tempDir=/custom-exports >"$TMP/custom.yaml"

python3 - "$TMP/external.yaml" "$TMP/embedded.yaml" "$TMP/custom.yaml" "$CHART/files/kubecap-agent-seccomp.json" "$CHART/Chart.yaml" <<'PY'
import json
import sys
import yaml


def load(path):
    with open(path, encoding="utf-8") as stream:
        return [item for item in yaml.safe_load_all(stream) if item]


def one(objects, kind, name):
    matches = [item for item in objects if item.get("kind") == kind and item.get("metadata", {}).get("name") == name]
    assert len(matches) == 1, (kind, name, len(matches))
    return matches[0]


def container(pod, name):
    matches = [item for item in pod["spec"]["template"]["spec"]["containers"] if item["name"] == name]
    assert len(matches) == 1, (name, len(matches))
    return matches[0]


external = load(sys.argv[1])
embedded = load(sys.argv[2])
server = one(external, "Deployment", "kubecap-server")
assert server["spec"]["replicas"] == 1
server_container = container(server, "server")
assert server_container["resources"] == {
    "requests": {"cpu": "100m", "memory": "128Mi"},
    "limits": {"cpu": "1", "memory": "1Gi"},
}
server_env = {item["name"]: item for item in server_container["env"]}
with open(sys.argv[5], encoding="utf-8") as stream:
    app_version = str(yaml.safe_load(stream)["appVersion"])
assert app_version != "dev"
assert "KUBECAP_VERSION" not in server_env, "Helm must not relabel the Server binary's linked release"
assert server_env["INGEST_QUEUE_SIZE"]["value"] == "10000"
assert server_env["CLICKHOUSE_BATCH_SIZE"]["value"] == "5000"
assert server_env["CLICKHOUSE_BATCH_INTERVAL"]["value"] == "500ms"
assert server_env["CLICKHOUSE_METADATA_TTL"]["value"] == "168h"
assert server_env["CLICKHOUSE_RAW_TTL"]["value"] == "24h"
assert server_env["POD_IP"]["valueFrom"]["fieldRef"]["fieldPath"] == "status.podIP"
assert server_env["ALLOWED_ORIGINS"]["value"] == "https://kubecap.example.com"
assert server_env["SECURE_COOKIES"]["value"] == "true"
assert server_env["LOGIN_PER_PEER_PER_MINUTE"]["value"] == "10"
assert server_env["LOGIN_GLOBAL_PER_MINUTE"]["value"] == "100"
assert server_env["EXPORT_CONCURRENCY"]["value"] == "2"
assert server_env["EXPORT_SPOOL_LIMIT"]["value"] == "1Gi"
assert server_env["EXPORT_TOTAL_SPOOL_LIMIT"]["value"] == "2Gi"
assert server_env["EXPORT_TEMP_DIR"]["value"] == "/var/tmp/kubecap/exports"
server_pod = server["spec"]["template"]["spec"]
assert server_pod["securityContext"] == {
    "runAsNonRoot": True, "runAsUser": 65532, "runAsGroup": 65532,
    "fsGroup": 65532, "fsGroupChangePolicy": "OnRootMismatch",
}
export_mount = [item for item in server_container["volumeMounts"] if item["name"] == "export-tmp"]
assert export_mount == [{"name": "export-tmp", "mountPath": "/var/tmp/kubecap/exports", "readOnly": False}]
export_volume = [item for item in server_pod["volumes"] if item["name"] == "export-tmp"]
assert export_volume == [{"name": "export-tmp", "emptyDir": {"sizeLimit": "2Gi"}}]
admin_port = [port for port in server_container["ports"] if port["name"] == "metrics"][0]
assert admin_port["containerPort"] == 9090
assert [item for item in server_pod["volumes"] if item["name"] == "mtls"][0]["secret"]["optional"] is True

agent = one(external, "DaemonSet", "kubecap-agent")
agent_pod = agent["spec"]["template"]["spec"]
assert agent_pod["hostPID"] is True
assert agent_pod["hostNetwork"] is True
assert agent_pod["nodeSelector"]["kubernetes.io/os"] == "linux"
agent_container = container(agent, "agent")
agent_env = {item["name"]: item for item in agent_container["env"]}
assert "KUBECAP_VERSION" not in agent_env, "Helm must not relabel the Agent binary's linked release"
expected_caps = ["SYS_ADMIN", "SYS_PTRACE", "NET_RAW", "NET_ADMIN", "BPF", "PERFMON", "SYS_RESOURCE", "IPC_LOCK"]
assert agent_container["securityContext"]["capabilities"]["add"] == expected_caps
assert agent_container["securityContext"]["privileged"] is False
assert agent_container["securityContext"]["seccompProfile"] == {"type": "Localhost", "localhostProfile": "kubecap/kubecap-agent.json"}
with open(sys.argv[4], encoding="utf-8") as stream:
    seccomp = json.load(stream)
assert seccomp["defaultAction"] == "SCMP_ACT_ERRNO"
for syscall, capability in [("setns", "CAP_SYS_ADMIN"), ("bpf", "CAP_BPF"), ("perf_event_open", "CAP_PERFMON")]:
    assert any(
        syscall in rule.get("names", []) and rule.get("action") == "SCMP_ACT_ALLOW" and capability in rule.get("includes", {}).get("caps", [])
        for rule in seccomp["syscalls"]
    ), (syscall, capability)
assert not any(item.get("hostPath", {}).get("path") == "/" for item in agent_pod.get("volumes", []))
secret_volumes = [item for item in agent_pod["volumes"] if item["name"] == "mtls"]
assert len(secret_volumes) == 1
items = {item["key"] for item in secret_volumes[0]["secret"]["items"]}
assert items == {"ca.crt", "tls.crt", "tls.key"}
assert secret_volumes[0]["secret"].get("optional", False) is False
assert not any(item.get("kind") == "Service" and item.get("metadata", {}).get("name") == "kubecap-agent" for item in external)

secret = one(external, "Secret", "kubecap-mtls")
assert not secret.get("data")
role = one(external, "Role", "kubecap-server-tls")
secret_rules = [rule for rule in role["rules"] if "secrets" in rule.get("resources", [])]
assert len(secret_rules) == 1
assert {"get", "create", "update"}.issubset(set(secret_rules[0]["verbs"]))
one(external, "RoleBinding", "kubecap-server-tls")
one(external, "ClusterRole", "kubecap-server")
server_policy = one(external, "NetworkPolicy", "kubecap-server")
agent_policy = one(external, "NetworkPolicy", "kubecap-agent")
assert not any(item.get("kind") == "NetworkPolicy" and item.get("metadata", {}).get("name") == "kubecap" for item in external)
assert agent_policy["spec"]["podSelector"]["matchLabels"]["app.kubernetes.io/name"] == "kubecap-agent"
assert len(agent_policy["spec"]["ingress"]) == 1
assert agent_policy["spec"]["ingress"][0]["from"] == [{"podSelector": {"matchLabels": {"app.kubernetes.io/name": "kubecap-server", "app.kubernetes.io/instance": "kubecap"}}}]
assert agent_policy["spec"]["ingress"][0]["ports"] == [{"port": 9443}]
server_web_rules = [rule for rule in server_policy["spec"]["ingress"] if any(port["port"] == 8080 for port in rule.get("ports", []))]
assert len(server_web_rules) == 1
web_from = server_web_rules[0]["from"]
assert {"namespaceSelector": {"matchLabels": {"kubernetes.io/metadata.name": "ingress-nginx"}}, "podSelector": {"matchLabels": {"app.kubernetes.io/name": "ingress-nginx"}}} in web_from
assert all(rule.get("from") != [{"podSelector": {}}] for rule in server_web_rules)
assert all(port["port"] not in {9443, 9000} for rule in server_policy["spec"]["ingress"] for port in rule.get("ports", []))
ingress = one(external, "Ingress", "kubecap-server")
assert ingress["spec"]["tls"][0]["hosts"] == ["kubecap.example.com"]
assert ingress["spec"]["tls"][0]["secretName"]
assert ingress["spec"]["rules"][0]["http"]["paths"][0]["backend"]["service"]["name"] == "kubecap-server"
assert not any(item.get("kind") == "StatefulSet" and item.get("metadata", {}).get("name") == "kubecap-clickhouse" for item in external)

clickhouse = one(embedded, "StatefulSet", "kubecap-clickhouse")
assert clickhouse["spec"]["replicas"] == 1
assert len(clickhouse["spec"]["volumeClaimTemplates"]) == 1
assert clickhouse["spec"]["volumeClaimTemplates"][0]["spec"]["resources"]["requests"]["storage"] == "20Gi"
clickhouse_env = {item["name"]: item for item in container(clickhouse, "clickhouse").get("env", [])}
assert clickhouse_env["CLICKHOUSE_SKIP_USER_SETUP"]["value"] == "1"
assert clickhouse_env["CLICKHOUSE_DB"]["value"] == "kubecap"
assert one(embedded, "Service", "kubecap-clickhouse")["spec"]["clusterIP"] == "None"
clickhouse_policy = one(embedded, "NetworkPolicy", "kubecap-clickhouse")
assert len(clickhouse_policy["spec"]["ingress"]) == 1
assert clickhouse_policy["spec"]["ingress"][0]["from"] == [{"podSelector": {"matchLabels": {"app.kubernetes.io/name": "kubecap-server", "app.kubernetes.io/instance": "kubecap"}}}]
assert clickhouse_policy["spec"]["ingress"][0]["ports"] == [{"port": 9000}]
privileged_agent = container(one(embedded, "DaemonSet", "kubecap-agent"), "agent")
assert privileged_agent["securityContext"]["privileged"] is True

custom = load(sys.argv[3])
custom_server = container(one(custom, "Deployment", "kubecap-server"), "server")
assert custom_server["args"] == ["--listen=:18080"]
custom_server_env = {item["name"]: item for item in custom_server["env"]}
assert custom_server_env["AGENT_PORT"]["value"] == "19443"
assert "KUBECAP_VERSION" not in custom_server_env
assert custom_server["image"].endswith(":cached-old"), custom_server["image"]
assert custom_server_env["EXPORT_CONCURRENCY"]["value"] == "3"
assert custom_server_env["EXPORT_SPOOL_LIMIT"]["value"] == "512Mi"
assert custom_server_env["EXPORT_TOTAL_SPOOL_LIMIT"]["value"] == "1Gi"
assert custom_server_env["EXPORT_TEMP_DIR"]["value"] == "/custom-exports"
custom_export_volume = [item for item in one(custom, "Deployment", "kubecap-server")["spec"]["template"]["spec"]["volumes"] if item["name"] == "export-tmp"]
assert custom_export_volume[0]["emptyDir"]["sizeLimit"] == "1Gi"
custom_agent = container(one(custom, "DaemonSet", "kubecap-agent"), "agent")
custom_agent_env = {item["name"]: item for item in custom_agent["env"]}
assert "KUBECAP_VERSION" not in custom_agent_env
assert custom_agent["image"].endswith(":independent-new"), custom_agent["image"]
assert custom_agent["args"] == ["--listen=:19443"]
custom_policy = one(custom, "NetworkPolicy", "kubecap-server")
custom_ingress = {port["port"] for rule in custom_policy["spec"]["ingress"] for port in rule.get("ports", [])}
assert {18080, 19090}.issubset(custom_ingress)
assert one(custom, "NetworkPolicy", "kubecap-agent")["spec"]["ingress"][0]["ports"] == [{"port": 19443}]
custom_egress = {port["port"] for rule in custom_policy["spec"]["egress"] for port in rule.get("ports", [])}
assert 19000 in custom_egress
assert 19443 in custom_egress
print("Helm render assertions passed")
PY

for dockerfile in "$ROOT/build/Dockerfile.server" "$ROOT/build/Dockerfile.agent"; do
  grep -q '^ARG KUBECAP_VERSION$' "$dockerfile"
  grep -q 'KUBECAP_VERSION is required; use the chart appVersion or explicit dev' "$dockerfile"
  if grep -q '^ARG KUBECAP_VERSION=' "$dockerfile"; then
    printf '%s silently defaults to a development identity\n' "$dockerfile" >&2
    exit 1
  fi
done

# The e2e build-time override reaches both binaries; Helm cannot replace it.
grep -q 'RELEASE_VERSION=${KUBECAP_VERSION:-' "$ROOT/tests/e2e/run.sh"
grep -Fq -- '-ldflags="-X github.com/kubenetworks/kubecap/internal/buildinfo.Version=${RELEASE_VERSION}"' "$ROOT/tests/e2e/run.sh"
test "$(make -C "$ROOT" -n build-images VERSION=9.8.7 | grep -c -- '--build-arg KUBECAP_VERSION=9.8.7')" -eq 2

grep -q "single-replica" "$CHART/templates/NOTES.txt"
grep -q "not highly available" "$CHART/templates/NOTES.txt"
